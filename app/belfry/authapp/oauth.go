package authapp

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/oauth"
	"github.com/jroedel/belfry/foundation/web"
)

// belfry as its own OAuth 2.1 authorization server for MCP (docs/03, "MCP
// authorization"): a client names itself by the URL of its Client ID
// Metadata Document, the person signs in and approves it, and the code the
// client gets back is exchanged, with PKCE, for an MCP key bound to that
// person. There is no dynamic registration and no client secret.

// tokenRate bounds the token endpoint per source, like the sign-in pages.
var tokenRate = web.Rate{Burst: 10, Every: 10 * time.Second}

// Paths of the authorization server and the resource it protects.
const (
	PathAuthorize        = "/oauth/authorize"
	PathToken            = "/oauth/token"
	PathServerMetadata   = "/.well-known/oauth-authorization-server"
	PathResourceMetadata = "/.well-known/oauth-protected-resource"
)

// OAuthConfig is what the OAuth endpoints that clients call directly need:
// the token endpoint and the metadata.
type OAuthConfig struct {
	Log   *slog.Logger
	Users *userbus.Business

	// BaseURL is belfry's public address: the issuer, and the resource is
	// BaseURL/mcp.
	BaseURL string

	// Now is the clock; time.Now outside tests.
	Now func() time.Time
}

// Challenge is the WWW-Authenticate value /mcp answers a request without a
// key with: it points the client at the resource's metadata, which names
// this authorization server (RFC 9728, section 5.1).
func Challenge(baseURL string) string {
	return `Bearer realm="belfry", resource_metadata="` + strings.TrimSuffix(baseURL, "/") + PathResourceMetadata + `"`
}

// OAuthRoutes adds the token endpoint and the metadata documents to mux.
// They are called by clients, not pages: they belong on a chain without
// the console's same-origin check, and they allow any origin, since no
// cookie is involved and a browser-based client must be able to read them.
func OAuthRoutes(mux *http.ServeMux, cfg OAuthConfig) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	base := strings.TrimSuffix(cfg.BaseURL, "/")

	server := oauth.ServerMetadata{
		Issuer:                            base,
		AuthorizationEndpoint:             base + PathAuthorize,
		TokenEndpoint:                     base + PathToken,
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		ClientIDMetadataDocumentSupported: true,

		AuthorizationResponseIssParameterSupported: true,
	}
	resource := oauth.ResourceMetadata{
		Resource:               base + "/mcp",
		AuthorizationServers:   []string{base},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "belfry",
	}

	serve := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, v) }
	}
	mux.Handle("GET "+PathServerMetadata, cors(serve(server)))
	mux.Handle("GET "+PathResourceMetadata, cors(serve(resource)))
	mux.Handle("GET "+PathResourceMetadata+"/mcp", cors(serve(resource)))
	mux.Handle("OPTIONS /.well-known/", cors(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))

	throttle := web.Throttle(web.Throttling{
		Rate: tokenRate,
		Key:  func(r *http.Request) string { return web.IPBucket(clientIP(r)) },
		Log:  cfg.Log,
	})
	t := tokenEndpoint{OAuthConfig: cfg}
	mux.Handle("POST "+PathToken, cors(throttle(http.HandlerFunc(t.token))))
	mux.Handle("OPTIONS "+PathToken, cors(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "the answer could not be written", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(body)
}

type tokenEndpoint struct{ OAuthConfig }

// token exchanges an authorization code for an MCP key (RFC 6749, section
// 4.1.3, with PKCE). The key is the access token; it doesn't expire, and is
// revoked on the person's page, so there is no refresh token.
func (t tokenEndpoint) token(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, code, desc string) {
		writeJSON(w, status, oauth.TokenError{Error: code, Description: desc})
	}

	if err := r.ParseForm(); err != nil {
		refuse(http.StatusBadRequest, "invalid_request", "the body is not a form")
		return
	}
	f := r.PostForm

	switch {
	case f.Get("grant_type") != "authorization_code":
		refuse(http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported")
		return
	case f.Get("code") == "", f.Get("client_id") == "", f.Get("redirect_uri") == "", f.Get("code_verifier") == "":
		refuse(http.StatusBadRequest, "invalid_request", "code, client_id, redirect_uri and code_verifier are all required")
		return
	}

	k, key, err := t.Users.RedeemCode(r.Context(), t.Now(), f.Get("code"), f.Get("client_id"), f.Get("redirect_uri"), f.Get("code_verifier"))
	switch {
	case errors.Is(err, userbus.ErrGrant):
		refuse(http.StatusBadRequest, "invalid_grant", "the code is wrong, used, expired, or was issued to another client, redirect URI or verifier")
		return
	case err != nil:
		t.Log.Error("redeeming an authorization code", "id", web.RequestIDFrom(r.Context()), "err", err)
		refuse(http.StatusInternalServerError, "server_error", "belfry failed to issue the key; start again")
		return
	}

	t.Log.Info("a key was issued through OAuth", "key", k.ID.String(), "client", k.ClientID)
	writeJSON(w, http.StatusOK, oauth.TokenAnswer{AccessToken: key, TokenType: "Bearer"})
}

// The authorization endpoint is a page: it sits on the console's chain,
// behind the session.

type authorizeView struct {
	Client  oauth.Client
	Host    string // the client document's host, which names who is asking
	Params  url.Values
	Problem string
}

// authRequest is an authorization request, checked: the client's document
// fetched, and the redirect URI one of its own. redirect is false while
// the request can't yet be answered at its redirect URI, because the
// client or the URI itself is in doubt; then the person is shown the
// problem instead (RFC 6749, section 4.1.2.1).
type authRequest struct {
	client   oauth.Client
	redirect string
	state    string
}

func (a app) checkAuthRequest(r *http.Request, v url.Values) (authRequest, string, string, bool) {
	client, err := a.Fetcher.Fetch(r.Context(), v.Get("client_id"))
	if err != nil {
		return authRequest{}, "", "This client couldn't be identified, so belfry won't send it anything: " + err.Error(), false
	}
	if !client.Redirects(v.Get("redirect_uri")) {
		return authRequest{}, "", "This client asked for its answer to go to an address its own document doesn't list.", false
	}

	req := authRequest{client: client, redirect: v.Get("redirect_uri"), state: v.Get("state")}
	resource := strings.TrimSuffix(a.BaseURL, "/") + "/mcp"

	switch {
	case v.Get("response_type") != "code":
		return req, "unsupported_response_type", "only response_type=code is supported", true
	case v.Get("code_challenge_method") != "S256" || !oauth.ValidChallenge(v.Get("code_challenge")):
		return req, "invalid_request", "PKCE with code_challenge_method=S256 is required", true
	case v.Get("resource") != "" && strings.TrimSuffix(v.Get("resource"), "/") != resource:
		return req, "invalid_target", "this server protects " + resource + " only", true
	}
	return req, "", "", true
}

// answerClient sends the person's browser back to the client with params.
func (a app) answerClient(w http.ResponseWriter, r *http.Request, req authRequest, params url.Values) {
	u, _ := url.Parse(req.redirect)
	q := u.Query()
	maps.Copy(q, params)
	if req.state != "" {
		q.Set("state", req.state)
	}
	q.Set("iss", strings.TrimSuffix(a.BaseURL, "/"))
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (a app) authorizeForm(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	req, code, desc, ok := a.checkAuthRequest(r, v)
	switch {
	case !ok:
		a.Pages.Render(w, r, http.StatusBadRequest, "authorize", page.View{Title: "Connect a client", Data: authorizeView{Problem: desc}})
		return
	case code != "":
		a.answerClient(w, r, req, url.Values{"error": {code}, "error_description": {desc}})
		return
	}

	p, signedIn := mid.PersonFrom(r.Context())
	if !signedIn {
		http.Redirect(w, r, "/signin?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}

	host := req.client.ClientID
	if u, err := url.Parse(req.client.ClientID); err == nil {
		host = u.Host
	}
	a.Pages.Render(w, r, http.StatusOK, "authorize", page.View{
		Title: "Connect " + req.client.ClientName, Person: &p,
		Data: authorizeView{Client: req.client, Host: host, Params: v},
	})
}

// authorize takes the person's decision. Everything is checked again: the
// form's hidden fields are the browser's to change.
func (a app) authorize(w http.ResponseWriter, r *http.Request) {
	p, signedIn := mid.PersonFrom(r.Context())
	if !signedIn {
		http.Error(w, "Sign in first.", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The form could not be read.", http.StatusBadRequest)
		return
	}

	v := r.PostForm
	req, code, desc, ok := a.checkAuthRequest(r, v)
	switch {
	case !ok:
		a.Pages.Render(w, r, http.StatusBadRequest, "authorize", page.View{Title: "Connect a client", Person: &p, Data: authorizeView{Problem: desc}})
		return
	case code != "":
		a.answerClient(w, r, req, url.Values{"error": {code}, "error_description": {desc}})
		return
	case v.Get("decision") != "approve":
		a.answerClient(w, r, req, url.Values{"error": {"access_denied"}, "error_description": {"the person declined"}})
		return
	}

	issued, err := a.Users.IssueCode(r.Context(), a.Now(), p, req.client, req.redirect, v.Get("code_challenge"))
	if err != nil {
		a.fail(w, r, "issuing an authorization code", err)
		return
	}
	a.answerClient(w, r, req, url.Values{"code": {issued}})
}
