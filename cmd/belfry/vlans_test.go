package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// An admin declares the VLANs on a sentinel's trunk port and what each
// must and must not reach; Claude reads them and proposes a change to
// them, which shows as a reachability change once approved.
func TestAnAdminDeclaresVLANsAndReachability(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	office, _ := s.enrol(owner, site, "a-office")

	if _, body := s.do("GET", site+"/declared/draft", nil, owner); !strings.Contains(body, "VLANs on trunk ports") || !strings.Contains(body, `name="vlan0_must"`) {
		t.Fatalf("the edit form has no VLAN rows:\n%s", body)
	}
	form := func(guestsMustNot string) url.Values {
		return url.Values{
			"base": {"0"}, "links": {"0"}, "networks": {"0"}, "vlans": {"3"},
			"vlan0_sentinel": {office.Sentinel}, "vlan0_iface": {"eth0"}, "vlan0_id": {"20"}, "vlan0_name": {"staff"},
			"vlan0_subnet": {"192.0.2.0/24"}, "vlan0_gateway": {"192.0.2.1"}, "vlan0_must": {"internet, 192.0.2.53:53"}, "vlan0_must_not": {"vlan 30"},
			"vlan1_sentinel": {office.Sentinel}, "vlan1_iface": {"eth0"}, "vlan1_id": {"30"}, "vlan1_name": {"guests"},
			"vlan1_must": {"internet"}, "vlan1_must_not": {guestsMustNot},
			"vlan2_sentinel": {office.Sentinel}, "vlan2_iface": {"eth0"}, "vlan2_id": {""},
		}
	}

	if resp, body := s.do("POST", site+"/declared/draft", form("vlan 20, under_score:445"), owner); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "not an address or a host name") {
		t.Errorf("a bad target = %d:\n%s", resp.StatusCode, body)
	}
	if resp, body := s.do("POST", site+"/declared/draft", form("vlan 40"), owner); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "vlan 40 isn&#39;t declared on eth0") {
		t.Errorf("a VLAN not on the trunk = %d:\n%s", resp.StatusCode, body)
	}
	if resp, body := s.do("POST", site+"/declared/draft", form("vlan 20, 192.0.2.10:445"), owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving = %d:\n%s", resp.StatusCode, body)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}
	_, body := s.do("GET", site+"/declared", nil, owner)
	for _, want := range []string{"eth0 VLAN 20", "staff", "internet, 192.0.2.53:53", "vlan 20, 192.0.2.10:445"} {
		if !strings.Contains(body, want) {
			t.Errorf("version 1's page doesn't show %q", want)
		}
	}
	if _, body := s.do("GET", site+"/declared/draft", nil, owner); !strings.Contains(body, `value="vlan 20, 192.0.2.10:445"`) {
		t.Errorf("the form doesn't carry the targets back")
	}

	session := s.connect(s.makeKey(owner))
	var got struct {
		Version  int
		Declared map[string]any
	}
	if msg := tool(t, session, "declared_state", map[string]any{"site": siteID}, &got); msg != "" {
		t.Fatalf("declared_state: %s", msg)
	}
	vlans, _ := got.Declared["vlans"].([]any)
	if len(vlans) != 2 {
		t.Fatalf("declared_state's vlans = %v", got.Declared["vlans"])
	}
	guests := vlans[1].(map[string]any)
	if guests["id"].(float64) != 30 || len(guests["must_not"].([]any)) != 2 {
		t.Errorf("VLAN 30 = %v", guests)
	}

	// Claude adds the printer to what guests must not reach.
	guests["must_not"] = append(guests["must_not"].([]any), "printer.example.org:631")
	var proposed struct{ Proposal struct{ ID string } }
	if msg := tool(t, session, "propose_declared_change", map[string]any{"site": siteID, "base": 1, "declared": got.Declared,
		"reasoning": "the guest network can open the parish printer's admin page"}, &proposed); msg != "" {
		t.Fatalf("propose_declared_change: %s", msg)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+proposed.Proposal.ID+"/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving the proposal = %d", resp.StatusCode)
	}
	var diff struct {
		Changes []struct {
			Part, Field string
			Observed    struct{ Item, To string }
		}
	}
	tool(t, session, "declared_state", map[string]any{"site": siteID, "from": 1, "to": 2}, &diff)
	if len(diff.Changes) != 1 || diff.Changes[0].Part != "reachability" || diff.Changes[0].Field != "must not reach" ||
		diff.Changes[0].Observed.Item != "eth0 vlan 30" || !strings.HasSuffix(diff.Changes[0].Observed.To, "printer.example.org:631") {
		t.Errorf("the changes from 1 to 2 = %+v", diff)
	}
}
