package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jroedel/belfry/business/domain/auditbus"
)

// An admin saves a site's Wi-Fi password, which the page lists by name
// only, and removes it.
func TestAnAdminSavesAWiFiPassword(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")

	if _, body := s.do("GET", site, nil, owner); !strings.Contains(body, site+"/passwords") {
		t.Errorf("the site page doesn't link to the passwords:\n%s", body)
	}
	if _, body := s.do("GET", site+"/passwords", nil, owner); !strings.Contains(body, "No passwords are saved") || !strings.Contains(body, `type="password"`) {
		t.Fatalf("the passwords page:\n%s", body)
	}

	const secret = "correct horse battery"
	if resp, _ := s.do("POST", site+"/passwords", url.Values{"ssid": {"a-hall"}, "password": {"short"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a short password = %d; want 422", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/passwords", url.Values{"ssid": {"a-hall"}, "password": {secret}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving = %d", resp.StatusCode)
	}
	_, body := s.do("GET", site+"/passwords", nil, owner)
	if !strings.Contains(body, "<td>a-hall</td>") || strings.Contains(body, "horse") {
		t.Errorf("after saving, the page shows:\n%s", body)
	}
	if entries, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.CredentialSet}); len(entries) != 1 {
		t.Errorf("%d credential.set entries; want 1", len(entries))
	}

	if resp, _ := s.do("POST", site+"/passwords", url.Values{"ssid": {"a-hall"}, "remove": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("removing = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", site+"/passwords", nil, owner); !strings.Contains(body, "No passwords are saved") {
		t.Errorf("after removing, the page shows:\n%s", body)
	}
}
