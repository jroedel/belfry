// Package oauth is the parts of an OAuth 2.1 authorization server that know
// nothing of who is signing in: PKCE (RFC 7636), which redirect URIs are
// acceptable, the metadata documents (RFC 8414, RFC 9728), and fetching a
// client's Client ID Metadata Document, where the client_id is the URL of
// a JSON document describing the client.
package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// VerifyPKCE reports whether verifier is the one challenge was made from,
// by S256, the only method accepted: plain would let a stolen code be
// redeemed by anyone who saw the challenge.
func VerifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(want), []byte(challenge)) == 1
}

// ValidChallenge is the shape of an S256 challenge: 43 characters of
// unpadded base64url.
func ValidChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil
}

// RedirectAllowed reports whether uri may receive a code: https anywhere, or
// http on this machine's loopback, where a desktop client listens
// (RFC 8252). No fragment, no credentials.
func RedirectAllowed(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || u.Fragment != "" || u.User != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return loopback(u.Hostname())
	}
	return false
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// Origin is uri's scheme, host and port, for a Content-Security-Policy
// that lets a form's answer redirect there; "" for one RedirectAllowed
// refuses.
func Origin(uri string) string {
	if !RedirectAllowed(uri) {
		return ""
	}
	u, _ := url.Parse(uri)

	// It goes into a header: nothing but what a host and port are made of,
	// so a crafted URI can't add a directive.
	if strings.ContainsFunc(u.Host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:[]", r))
	}) {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// public reports whether a is an address on the internet, not one inside
// a network: a fetch the client chose must not reach the server's own
// services or its neighbours (SSRF).
func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!cgnat.Contains(a) && !reserved.Contains(a)
}

var (
	cgnat    = netip.MustParsePrefix("100.64.0.0/10") // carrier-grade NAT, and Tailscale's addresses
	reserved = netip.MustParsePrefix("198.18.0.0/15") // benchmarking
)

// hostPort splits a dial address.
func hostPort(addr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	return a, err == nil
}
