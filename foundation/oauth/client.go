package oauth

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"syscall"
	"time"
)

// Client is what a Client ID Metadata Document says about a client.
type Client struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	ClientURI    string   `json:"client_uri,omitempty"`
	RedirectURIs []string `json:"redirect_uris"`

	// TokenEndpointAuthMethod must be "none" or absent: a public client,
	// which proves itself with PKCE rather than a secret.
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
}

// Redirects reports whether uri is one of the client's redirect URIs,
// exactly, and one RedirectAllowed accepts.
func (c Client) Redirects(uri string) bool {
	return RedirectAllowed(uri) && slices.Contains(c.RedirectURIs, uri)
}

// ErrClient is a client_id whose document can't be fetched or doesn't
// describe a client.
var ErrClient = errors.New("the client could not be identified")

// Limits on fetching a client's document.
const (
	fetchTimeout = 5 * time.Second
	maxDocument  = 64 << 10
)

// Fetcher fetches Client ID Metadata Documents. The zero value refuses any
// address that isn't public; tests set AllowPrivate to reach their own
// server.
type Fetcher struct {
	AllowPrivate bool

	// Client is the HTTP client to use; one is made when nil. Its
	// transport must dial through Dialer for the address check to hold.
	Client *http.Client
}

// Dialer is a dialer that refuses non-public addresses unless allowPrivate,
// checked on the address actually connected to, after DNS, so a name that
// resolves inside a network is refused too.
func Dialer(allowPrivate bool) *net.Dialer {
	return &net.Dialer{
		Timeout: fetchTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			a, ok := hostPort(address)
			if !ok || (!allowPrivate && !public(a)) {
				return fmt.Errorf("%w: %s is not a public address", ErrClient, address)
			}
			return nil
		},
	}
}

// Fetch reads and checks the document at clientID: https, at most 64 KB,
// no redirects, JSON whose client_id is the URL it came from, a public
// client with at least one acceptable redirect URI.
func (f Fetcher) Fetch(ctx context.Context, clientID string) (Client, error) {
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Path == "" || u.Path == "/" {
		return Client{}, fmt.Errorf("%w: a client_id is the https URL of the client's metadata document", ErrClient)
	}

	hc := f.Client
	if hc == nil {
		hc = &http.Client{Transport: &http.Transport{DialContext: Dialer(f.AllowPrivate).DialContext, Proxy: nil}}
	}
	c := *hc
	c.Timeout = fetchTimeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return Client{}, fmt.Errorf("%w: %v", ErrClient, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.Do(req)
	if err != nil {
		return Client{}, fmt.Errorf("%w: fetching its document: %v", ErrClient, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Client{}, fmt.Errorf("%w: its document answered %d", ErrClient, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil || len(body) > maxDocument {
		return Client{}, fmt.Errorf("%w: its document is unreadable or larger than %d bytes", ErrClient, maxDocument)
	}

	var cl Client
	if err := json.Unmarshal(body, &cl); err != nil {
		return Client{}, fmt.Errorf("%w: its document is not JSON: %v", ErrClient, err)
	}
	switch {
	case cl.ClientID != clientID:
		return Client{}, fmt.Errorf("%w: its document names another client_id", ErrClient)
	case cl.TokenEndpointAuthMethod != "" && cl.TokenEndpointAuthMethod != "none":
		return Client{}, fmt.Errorf("%w: only public clients, which use PKCE and no secret, are accepted", ErrClient)
	case !slices.ContainsFunc(cl.RedirectURIs, RedirectAllowed):
		return Client{}, fmt.Errorf("%w: its document lists no acceptable redirect URI", ErrClient)
	}
	if cl.ClientName == "" {
		cl.ClientName = u.Host
	}
	return cl, nil
}
