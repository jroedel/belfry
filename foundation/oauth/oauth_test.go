package oauth_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jroedel/belfry/foundation/oauth"
)

func TestVerifyPKCE(t *testing.T) {
	// RFC 7636, appendix B.
	verifier, challenge := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if !oauth.ValidChallenge(challenge) || !oauth.VerifyPKCE(verifier, challenge) {
		t.Error("the RFC's example doesn't verify")
	}
	if oauth.VerifyPKCE(verifier+"x", challenge) || oauth.VerifyPKCE("short", challenge) {
		t.Error("a wrong verifier verifies")
	}
	if oauth.ValidChallenge(verifier+"===") || oauth.ValidChallenge("") {
		t.Error("a malformed challenge is accepted")
	}
}

func TestRedirectAllowed(t *testing.T) {
	for uri, want := range map[string]bool{
		"https://client.example.org/callback":      true,
		"http://localhost:33418/callback":          true,
		"http://127.0.0.1:8080/cb":                 true,
		"http://[::1]:8080/cb":                     true,
		"http://client.example.org/callback":       false,
		"https://client.example.org/callback#frag": false,
		"https://user:pw@client.example.org/":      false,
		"javascript:alert(1)":                      false,
		"client.example.org/callback":              false,
		"custom-scheme://callback":                 false,
	} {
		if got := oauth.RedirectAllowed(uri); got != want {
			t.Errorf("RedirectAllowed(%q) = %v, want %v", uri, got, want)
		}
	}
	if got := oauth.Origin("https://client.example.org:8443/cb?x=1"); got != "https://client.example.org:8443" {
		t.Errorf("Origin = %q", got)
	}
}

// A loopback redirect matches its listed URI on any port (RFC 8252,
// section 7.3); nothing else about it, and nothing else at all, is loose.
func TestALoopbackRedirectMatchesAnyPort(t *testing.T) {
	c := oauth.Client{RedirectURIs: []string{
		"http://localhost/callback", "http://127.0.0.1/callback", "http://[::1]:9000/cb?x=1",
		"https://client.example.org/callback",
	}}
	for uri, want := range map[string]bool{
		"http://localhost/callback":                true,
		"http://localhost:54321/callback":          true,
		"http://127.0.0.1:54321/callback":          true,
		"http://[::1]:1234/cb?x=1":                 true,
		"http://[::1]:1234/cb?x=2":                 false,
		"http://localhost:54321/other":             false,
		"http://localhost:54321/callback/":         false,
		"http://127.0.0.1:54321/callback#f":        false,
		"http://localhost:54321/callback?x=1":      false,
		"http://127.0.0.2:54321/callback":          false,
		"http://user@localhost:5/callback":         false,
		"https://localhost:54321/callback":         false,
		"https://client.example.org/callback":      true,
		"https://client.example.org:8443/callback": false,
	} {
		if got := c.Redirects(uri); got != want {
			t.Errorf("Redirects(%q) = %v, want %v", uri, got, want)
		}
	}
}

func TestFetch(t *testing.T) {
	var doc string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, doc)
	}))
	t.Cleanup(srv.Close)
	clientID := srv.URL + "/oauth/client.json"

	f := oauth.Fetcher{AllowPrivate: true, Client: srv.Client()}

	doc = `{"client_id": "` + clientID + `", "client_name": "Claude", "redirect_uris": ["https://claude.example.org/callback", "ftp://nope"]}`
	c, err := f.Fetch(t.Context(), clientID)
	if err != nil || c.ClientName != "Claude" || !c.Redirects("https://claude.example.org/callback") || c.Redirects("ftp://nope") {
		t.Fatalf("Fetch = %+v, %v", c, err)
	}

	for name, bad := range map[string]string{
		"another client_id": `{"client_id": "https://elsewhere.example.org/c.json", "redirect_uris": ["https://claude.example.org/cb"]}`,
		"a secret":          `{"client_id": "` + clientID + `", "redirect_uris": ["https://claude.example.org/cb"], "token_endpoint_auth_method": "client_secret_basic"}`,
		"no redirect":       `{"client_id": "` + clientID + `", "redirect_uris": ["http://claude.example.org/cb"]}`,
		"not JSON":          `<html>`,
	} {
		doc = bad
		if _, err := f.Fetch(t.Context(), clientID); !errors.Is(err, oauth.ErrClient) {
			t.Errorf("%s: Fetch = %v, want ErrClient", name, err)
		}
	}

	// Without AllowPrivate, an address inside a network is refused before
	// anything is sent to it.
	doc = `{"client_id": "` + clientID + `", "redirect_uris": ["https://claude.example.org/cb"]}`
	if _, err := (oauth.Fetcher{}).Fetch(t.Context(), clientID); !errors.Is(err, oauth.ErrClient) {
		t.Errorf("fetching from a loopback address = %v, want ErrClient", err)
	}

	for _, id := range []string{"http://client.example.org/c.json", "https://client.example.org/", "not a url"} {
		if _, err := f.Fetch(t.Context(), id); !errors.Is(err, oauth.ErrClient) {
			t.Errorf("Fetch(%q) = %v, want ErrClient", id, err)
		}
	}
}
