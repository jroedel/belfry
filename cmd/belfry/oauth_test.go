package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/jroedel/belfry/foundation/oauth"
)

// TestClaudeConnectsThroughOAuth walks the flow an MCP client follows:
// /mcp refuses and names its metadata, the metadata names belfry as the
// authorization server, the person approves, and the code and verifier
// become a key that /mcp takes.
func TestClaudeConnectsThroughOAuth(t *testing.T) {
	// The client's document, at its own https address. Like Claude Code's,
	// it lists its loopback callback without a port, and the client asks
	// for the port it is listening on (RFC 8252, section 7.3).
	var clientID string
	const listed, callback = "http://127.0.0.1/callback", "http://127.0.0.1:33418/callback"
	doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"client_id": %q, "client_name": "Claude", "redirect_uris": [%q]}`, clientID, listed)
	}))
	t.Cleanup(doc.Close)
	clientID = doc.URL + "/oauth/client.json"

	s := newServerWith(t, nil, oauth.Fetcher{AllowPrivate: true, Client: doc.Client()})
	owner := s.owner()
	s.createSite(owner, "Site A")

	// 1. /mcp without a key points at the resource's metadata.
	resp, _ := s.call("POST", "/mcp", []byte(`{}`), false, "", nil)
	challenge := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, `resource_metadata="https://belfry.example.org/.well-known/oauth-protected-resource"`) {
		t.Fatalf("/mcp with no key = %d, %q", resp.StatusCode, challenge)
	}

	// 2. The metadata names belfry and its endpoints.
	var resource oauth.ResourceMetadata
	getJSON(t, s, "/.well-known/oauth-protected-resource", &resource)
	if resource.Resource != "https://belfry.example.org/mcp" || len(resource.AuthorizationServers) != 1 {
		t.Errorf("resource metadata = %+v", resource)
	}
	var server oauth.ServerMetadata
	getJSON(t, s, "/.well-known/oauth-authorization-server", &server)
	if server.AuthorizationEndpoint != "https://belfry.example.org/oauth/authorize" || !server.ClientIDMetadataDocumentSupported ||
		len(server.CodeChallengeMethodsSupported) != 1 || server.CodeChallengeMethodsSupported[0] != "S256" {
		t.Errorf("server metadata = %+v", server)
	}

	// 3. The person approves.
	verifier := "a-verifier-of-at-least-forty-three-characters-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {callback}, "state": {"xyz"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"resource": {"https://belfry.example.org/mcp"},
	}
	authorize := "/oauth/authorize?" + params.Encode()

	if resp, _ := s.do("GET", authorize, nil, ""); resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/signin?next=") {
		t.Errorf("authorizing signed out = %d to %q, want the sign-in page", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp, body := s.do("GET", authorize, nil, owner)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Connect Claude?") {
		t.Fatalf("the consent page = %d:\n%s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' http://127.0.0.1:33418") {
		t.Errorf("the consent page's CSP doesn't let its answer reach the client: %q", csp)
	}

	form := url.Values{"decision": {"approve"}}
	maps.Copy(form, params)
	resp, _ = s.do("POST", "/oauth/authorize", form, owner)
	back, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || err != nil || !strings.HasPrefix(back.String(), callback+"?") {
		t.Fatalf("approving = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	code := back.Query().Get("code")
	if code == "" || back.Query().Get("state") != "xyz" || back.Query().Get("iss") != "https://belfry.example.org" {
		t.Fatalf("the answer to the client = %s", back)
	}

	// 4. The code and verifier become a key, once.
	token := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	var answer oauth.TokenAnswer
	if status := postForm(t, s, "/oauth/token", token, &answer); status != http.StatusOK || !strings.HasPrefix(answer.AccessToken, "belfry_") || answer.TokenType != "Bearer" {
		t.Fatalf("the token endpoint = %d, %+v", status, answer)
	}
	var refused oauth.TokenError
	if status := postForm(t, s, "/oauth/token", token, &refused); status != http.StatusBadRequest || refused.Error != "invalid_grant" {
		t.Errorf("redeeming the code twice = %d, %+v", status, refused)
	}

	// 5. The key reads, and is listed on the person's page.
	session := s.connect(answer.AccessToken)
	var sites struct{ Sites []struct{ Name string } }
	tool(t, session, "list_sites", map[string]any{}, &sites)
	if len(sites.Sites) != 1 {
		t.Errorf("list_sites through the OAuth key = %+v", sites)
	}
	if _, body := s.do("GET", "/me", nil, owner); !strings.Contains(body, "Claude, for Owner") || !strings.Contains(body, clientID) {
		t.Errorf("the person's page doesn't list the OAuth key:\n%s", body)
	}
}

func TestOAuthRefusesWhatItShould(t *testing.T) {
	var clientID string
	const callback = "https://claude.example.org/callback"
	doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/c.json" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"client_id": %q, "client_name": "Claude", "redirect_uris": [%q]}`, clientID, callback)
	}))
	t.Cleanup(doc.Close)
	clientID = doc.URL + "/c.json"

	s := newServerWith(t, nil, oauth.Fetcher{AllowPrivate: true, Client: doc.Client()})
	owner := s.owner()

	good := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {callback},
		"code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
	}
	with := func(k, v string) string {
		q := url.Values{}
		maps.Copy(q, good)
		q.Set(k, v)
		return "/oauth/authorize?" + q.Encode()
	}

	// A redirect URI the client's document doesn't list is never redirected to.
	if resp, body := s.do("GET", with("redirect_uri", "https://attacker.example.org/cb"), nil, owner); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "doesn") {
		t.Errorf("an unlisted redirect URI = %d", resp.StatusCode)
	}
	// Nor is a client whose document can't be fetched.
	if resp, _ := s.do("GET", with("client_id", doc.URL+"/nobody.json"), nil, owner); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown client = %d", resp.StatusCode)
	}
	// Without PKCE, the client hears why.
	resp, _ := s.do("GET", with("code_challenge_method", "plain"), nil, owner)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "error=invalid_request") || !strings.HasPrefix(loc, callback) {
		t.Errorf("plain PKCE = %d to %q", resp.StatusCode, loc)
	}
	// Declining tells the client so.
	form := url.Values{"decision": {"deny"}}
	maps.Copy(form, good)
	resp, _ = s.do("POST", "/oauth/authorize", form, owner)
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "error=access_denied") {
		t.Errorf("declining = %d to %q", resp.StatusCode, loc)
	}

	var refused oauth.TokenError
	if status := postForm(t, s, "/oauth/token", url.Values{"grant_type": {"password"}}, &refused); status != http.StatusBadRequest || refused.Error != "unsupported_grant_type" {
		t.Errorf("a password grant = %d, %+v", status, refused)
	}
	bad := url.Values{"grant_type": {"authorization_code"}, "code": {"nonsense"}, "client_id": {clientID}, "redirect_uri": {callback}, "code_verifier": {strings.Repeat("v", 43)}}
	if status := postForm(t, s, "/oauth/token", bad, &refused); status != http.StatusBadRequest || refused.Error != "invalid_grant" {
		t.Errorf("a made-up code = %d, %+v", status, refused)
	}
}

func getJSON(t *testing.T, s server, path string, out any) {
	t.Helper()
	resp, body := s.call("GET", path, nil, false, "", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("GET %s = %d (CORS %q)", path, resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

// postForm posts as an MCP client does: a form, no cookie, no Origin.
func postForm(t *testing.T, s server, path string, form url.Values, out any) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), "POST", s.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("POST %s answered %d %s: %v", path, resp.StatusCode, b, err)
	}
	return resp.StatusCode
}
