package main

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jroedel/belfry/business/domain/auditbus"
)

// owner makes the first owner through the bootstrap pages, and returns their
// session cookie.
func (s server) owner() string {
	s.t.Helper()

	before := s.mail.Len()
	s.do("POST", "/bootstrap", url.Values{"secret": {testBootstrap}, "email": {"owner@example.org"}, "name": {"Owner"}}, "")
	m, _ := s.awaitMail(before)

	resp, _ := s.do("POST", "/signin/code", url.Values{
		"email": {"owner@example.org"}, "code": {sixDigits.FindString(m.Text)}, "bootstrap": {testBootstrap},
	}, "")
	cookie := sessionFrom(resp)
	if cookie == "" {
		s.t.Fatalf("the bootstrap gave no session: %d", resp.StatusCode)
	}
	return cookie
}

// createSite adds a site through the form and returns its page's path.
func (s server) createSite(cookie, name string) string {
	s.t.Helper()

	resp, body := s.do("POST", "/sites", url.Values{"name": {name}, "time_zone": {"Europe/Berlin"}}, cookie)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/sites/") {
		s.t.Fatalf("POST /sites = %d to %q:\n%s", resp.StatusCode, loc, body)
	}
	return loc
}

var inviteLink = regexp.MustCompile(`https://belfry\.example\.org(/invite\?token=\S+)`)

func TestAnOwnerMakesASiteAndInvitesAViewer(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()

	site := s.createSite(owner, "Site A")

	if _, body := s.do("GET", "/", nil, owner); !strings.Contains(body, "Site A") {
		t.Fatalf("the sites page doesn't list site A:\n%s", body)
	}

	resp, _ := s.do("POST", site+"/invitations", url.Values{"email": {"viewer.a@example.org"}, "role": {"viewer"}}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("inviting = %d", resp.StatusCode)
	}

	m, _ := s.mail.Last()
	match := inviteLink.FindStringSubmatch(m.Text)
	if m.To != "viewer.a@example.org" || match == nil {
		t.Fatalf("the invitation mail: to %q, text:\n%s", m.To, m.Text)
	}
	link := match[1]

	// Followed signed out, the link offers a code to the invited address and
	// brings the person back to itself.
	resp, body := s.do("GET", link, nil, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `value="viewer.a@example.org"`) {
		t.Fatalf("GET the invitation signed out = %d:\n%s", resp.StatusCode, body)
	}

	before := s.mail.Len()
	resp, _ = s.do("POST", "/signin", url.Values{"email": {"viewer.a@example.org"}, "next": {link}}, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("asking for a code = %d", resp.StatusCode)
	}
	m, _ = s.awaitMail(before)
	resp, _ = s.do("POST", "/signin/code", url.Values{
		"email": {"viewer.a@example.org"}, "code": {sixDigits.FindString(m.Text)}, "next": {link},
	}, "")
	viewer := sessionFrom(resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != link || viewer == "" {
		t.Fatalf("signing in from the invitation = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Before accepting, the site is not theirs to see.
	if resp, _ := s.do("GET", site, nil, viewer); resp.StatusCode != http.StatusNotFound {
		t.Errorf("the site before accepting = %d; want 404", resp.StatusCode)
	}

	token, _ := url.ParseQuery(strings.TrimPrefix(link, "/invite?"))
	resp, _ = s.do("POST", "/invite", url.Values{"token": {token.Get("token")}}, viewer)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != site {
		t.Fatalf("accepting = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp, body = s.do("GET", site, nil, viewer)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "Invite someone") {
		t.Errorf("a viewer's site page = %d, with the invite form: %v", resp.StatusCode, strings.Contains(body, "Invite someone"))
	}

	// The form being absent is a convenience; the bus refusing is the rule.
	resp, _ = s.do("POST", site+"/invitations", url.Values{"email": {"x@example.org"}, "role": {"admin"}}, viewer)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer posting an invitation = %d; want 403", resp.StatusCode)
	}
	resp, _ = s.do("POST", "/sites", url.Values{"name": {"Site B"}}, viewer)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer creating a site = %d; want 403", resp.StatusCode)
	}

	// The link is spent.
	if resp, _ := s.do("GET", link, nil, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a used invitation link = %d; want 404", resp.StatusCode)
	}

	resp, body = s.do("GET", "/audit", nil, viewer)
	for _, verb := range []string{"site.create", "invitation.create", "membership.grant"} {
		if !strings.Contains(body, "<td>"+verb) {
			t.Errorf("the viewer's audit page (%d) lacks %s", resp.StatusCode, verb)
		}
	}
	if strings.Contains(body, "<td>owner.bootstrap") {
		t.Error("a viewer sees the owner.bootstrap entry, which belongs to no site")
	}

	entries, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.MembershipGrant})
	if len(entries) != 1 {
		t.Errorf("%d membership.grant entries; want 1", len(entries))
	}
}

func TestSomeoneWithNoRoleSeesNoSites(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	s.users.EnsurePerson(t.Context(), timeNow(), "a@example.org", "")
	cookie := s.signIn("a@example.org")

	if _, body := s.do("GET", "/", nil, cookie); strings.Contains(body, "Site A") || !strings.Contains(body, "don't have a role") {
		t.Errorf("the sites page for someone with no role:\n%s", body)
	}
	if resp, _ := s.do("GET", site, nil, cookie); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a site they hold no role at = %d; want 404", resp.StatusCode)
	}
	if _, body := s.do("GET", "/audit", nil, cookie); strings.Contains(body, "<td>site.create") {
		t.Error("someone with no role reads the audit log")
	}
	if resp, _ := s.do("GET", "/sites/not-a-uuid", nil, cookie); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a malformed site id = %d; want 404", resp.StatusCode)
	}
}

func TestAnAdminChangesTheProbeTargets(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	resp, body := s.do("GET", site+"/probes", nil, owner)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "uses belfry's defaults") || !strings.Contains(body, "pool.ntp.org") {
		t.Fatalf("GET probes = %d:\n%s", resp.StatusCode, body)
	}

	resp, _ = s.do("POST", site+"/probes", url.Values{
		"dns_name": {"example.org"}, "dns": {"192.0.2.53\r\n\r\n"}, "dot": {""},
		"http": {"http://example.org/204"}, "ntp": {"time.example.org\r\n192.0.2.123"},
	}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving probe targets = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", site+"/probes", nil, owner); !strings.Contains(body, "has its own targets") || !strings.Contains(body, "192.0.2.123") || strings.Contains(body, "pool.ntp.org") {
		t.Errorf("after saving, the page shows:\n%s", body)
	}

	if resp, _ := s.do("POST", site+"/probes", url.Values{"dns_name": {"example.org"}, "http": {"ftp://example.org/"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("an ftp address = %d, want 422", resp.StatusCode)
	}

	if resp, _ := s.do("POST", site+"/probes", url.Values{"reset": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("resetting = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", site+"/probes", nil, owner); !strings.Contains(body, "pool.ntp.org") {
		t.Error("after resetting, the page doesn't show the defaults")
	}
}

var shownKey = regexp.MustCompile(`<pre><code>(belfry_[^<]+)</code></pre>`)

func TestAPersonMakesAndRevokesAKey(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()

	resp, body := s.do("POST", "/me/keys", url.Values{"name": {"Claude Code"}}, owner)
	m := shownKey.FindStringSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil || !strings.Contains(body, "claude mcp add --transport http belfry https://belfry.example.org/mcp") {
		t.Fatalf("making a key = %d:\n%s", resp.StatusCode, body)
	}

	// The key is shown once; the page lists it without it.
	_, body = s.do("GET", "/me", nil, owner)
	if strings.Contains(body, m[1]) || !strings.Contains(body, "Claude Code") {
		t.Errorf("the page after making a key:\n%s", body)
	}

	_, body = s.do("GET", "/me", nil, owner)
	id := regexp.MustCompile(`/me/keys/([0-9a-f-]{36})/revoke`).FindStringSubmatch(body)
	if id == nil {
		t.Fatalf("no revoke button:\n%s", body)
	}
	if resp, _ := s.do("POST", "/me/keys/"+id[1]+"/revoke", url.Values{}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("revoking = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", "/me", nil, owner); !strings.Contains(body, "revoked") {
		t.Errorf("the page doesn't show the key revoked:\n%s", body)
	}
}
