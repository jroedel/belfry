package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jroedel/belfry/business/domain/auditbus"
)

func TestAnAdminDeclaresTheSiteAndClaudeReadsIt(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall, _ := s.enrol(owner, site, "a-hall")

	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "Nothing is declared yet") || !strings.Contains(body, "Declare this site's state") {
		t.Fatalf("a new site's declared state page:\n%s", body)
	}
	if resp, body := s.do("GET", site+"/declared/draft", nil, owner); resp.StatusCode != http.StatusOK || !strings.Contains(body, ">a-hall</option>") {
		t.Fatalf("the edit form = %d:\n%s", resp.StatusCode, body)
	}

	form := func(base, vlan string) url.Values {
		return url.Values{
			"base": {base}, "links": {"2"}, "networks": {"3"},
			"place_" + hall.Sentinel: {"upstairs hall"},
			"link0_sentinel":         {hall.Sentinel}, "link0_iface": {"wlan0"}, "link0_ssid": {"a-hall"}, "link0_bands": {"5"}, "link0_vlan": {vlan},
			"link1_sentinel": {hall.Sentinel}, "link1_iface": {""},
			"net0_ssid": {"a-hall"}, "net0_security": {"wpa3-sae"}, "net0_pmf": {"required"}, "net0_ft": {"1"}, "net0_channels": {"36 40"},
			"net1_ssid": {""}, "net1_hidden": {"1"}, "net1_security": {"wpa2-psk"}, "net1_pmf": {"capable"},
			"net2_ssid": {""}, "net2_security": {"open"}, "net2_pmf": {"off"},
			"neighbours": {"next-door\r\n\r\ncafe-guest"},
			"weak_dbm":   {"−70"}, "dns_ms": {""},
		}
	}

	if resp, body := s.do("POST", site+"/declared/draft", form("0", "10"), owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving the draft = %d:\n%s", resp.StatusCode, body)
	}
	_, body := s.do("GET", site+"/declared", nil, owner)
	if !strings.Contains(body, "A draft is waiting") || !strings.Contains(body, "Approve as version 1") || !strings.Contains(body, "cafe-guest") {
		t.Fatalf("the page with a draft:\n%s", body)
	}

	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"note": {"first"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("approving without saying the admins are authorised = %d; want 422", resp.StatusCode)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"note": {"first"}, "authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}
	_, body = s.do("GET", site+"/declared", nil, owner)
	for _, want := range []string{"Version 1", "upstairs hall", "(hidden)", "-70 dBm", "36 40", "wpa3-sae", "first"} {
		if !strings.Contains(body, want) {
			t.Errorf("version 1's page doesn't show %q", want)
		}
	}

	if resp, _ := s.do("POST", site+"/declared/draft", form("1", "ten"), owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a VLAN of \"ten\" = %d; want 422", resp.StatusCode)
	}

	if resp, _ := s.do("POST", site+"/declared/draft", form("1", "20"), owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("saving a second draft failed")
	}
	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "vlan: 10 → 20") {
		t.Errorf("the second draft's changes aren't shown:\n%s", body)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("approving version 2 failed")
	}
	if _, body := s.do("GET", site+"/declared?from=1&to=2", nil, owner); !strings.Contains(body, "From version 1 to 2") || !strings.Contains(body, "vlan: 10 → 20") {
		t.Errorf("the diff between versions:\n%s", body)
	}
	if resp, _ := s.do("POST", site+"/declared/draft", form("1", "30"), owner); resp.StatusCode != http.StatusConflict {
		t.Errorf("a draft from version 1 after version 2 = %d; want 409", resp.StatusCode)
	}

	entries, err := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.DeclaredApprove})
	if err != nil || len(entries) != 2 {
		t.Errorf("audit = %d entries, %v; want two approvals", len(entries), err)
	}

	session := s.connect(s.makeKey(owner))
	var got struct {
		Version  int
		Declared struct {
			Links []struct {
				VLAN     int
				Observed struct{ SSID string }
			}
			Networks   []struct{ Security string }
			Thresholds struct {
				WeakDBm int `json:"weak_dbm"`
			}
			Observed struct{ Neighbours []string }
		}
	}
	if msg := tool(t, session, "declared_state", map[string]any{"site": siteID}, &got); msg != "" {
		t.Fatalf("declared_state: %s", msg)
	}
	if got.Version != 2 || len(got.Declared.Links) != 1 || got.Declared.Links[0].VLAN != 20 || got.Declared.Links[0].Observed.SSID != "a-hall" ||
		len(got.Declared.Networks) != 2 || got.Declared.Thresholds.WeakDBm != -70 || len(got.Declared.Observed.Neighbours) != 2 {
		t.Errorf("declared_state = %+v", got)
	}

	var diff struct {
		Changes []struct {
			Field    string
			Observed struct{ From, To string }
		}
	}
	if msg := tool(t, session, "declared_state", map[string]any{"site": siteID, "from": 1, "to": 2}, &diff); msg != "" {
		t.Fatalf("declared_state from 1 to 2: %s", msg)
	}
	if len(diff.Changes) != 1 || diff.Changes[0].Field != "vlan" || diff.Changes[0].Observed.To != "20" {
		t.Errorf("the changes from 1 to 2 = %+v", diff)
	}
}
