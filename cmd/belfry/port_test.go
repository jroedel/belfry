package main

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Two sentinels hear BPDUs on their ports, and one hears a second DHCP
// server. The admin declares BPDUs expected on one port and none on the
// other: the other's BPDUs are drift and a Port topology alert, the second
// DHCP server is an alert too, and acknowledging one ends it for good.
func TestPortListen(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall := s.enrolSealed(owner, site, "a-hall")
	office := s.enrolSealed(owner, site, "a-office")

	neighbour := &wire.LLDPNeighbour{Chassis: "02:00:5e:00:53:01", Port: "gi1/0/7", Name: "a-switch", PortDesc: "to a-hall"}
	minute := func(at time.Time, h wire.PortHeard) wire.Item {
		b, _ := json.Marshal(h)
		return wire.Item{Kind: "port", Iface: "eth0", At: at, State: b}
	}
	now := time.Now().UTC()
	heard := wire.PortHeard{BPDUs: 30, Root: "1000.02005e005301", Bridge: "8000.02005e005301", Proto: "rstp", LLDP: neighbour,
		DHCP: []wire.DHCPHeard{{Server: "192.0.2.1", N: 1, Offered: "192.0.2.50"}}}
	bpdu := map[string]any{"root": "1000.02005e005301", "bridge": "8000.02005e005301", "proto": "rstp"}
	for _, f := range []*fakeSentinel{hall, office} {
		if err := f.report(
			minute(now.Add(-3*time.Minute), heard), minute(now.Add(-2*time.Minute), heard), minute(now.Add(-time.Minute), heard),
			ev("port.bpdu_seen", "eth0", bpdu),
		); err != nil {
			t.Fatal(err)
		}
	}
	if err := hall.report(ev("port.second_dhcp", "eth0", map[string]any{"server": "192.0.2.9", "first": "192.0.2.1"})); err != nil {
		t.Fatal(err)
	}

	// The sentinel page shows what the port heard.
	_, page := s.do("GET", site+"/sentinels/"+hall.id, nil, owner)
	for _, want := range []string{"<h2>Port</h2>", "30 rstp, root bridge 1000.02005e005301", "a-switch, port gi1/0/7 (to a-hall)", "192.0.2.1, offering 192.0.2.50"} {
		if !strings.Contains(page, want) {
			t.Errorf("the sentinel page doesn't show %q", want)
		}
	}

	// The admin declares the ports.
	if _, body := s.do("GET", site+"/declared/draft", nil, owner); !strings.Contains(body, `name="port0_bpdus"`) {
		t.Fatalf("the edit form has no port rows:\n%s", body)
	}
	resp, body := s.do("POST", site+"/declared/draft", url.Values{
		"base": {"0"}, "links": {"0"}, "networks": {"0"}, "vlans": {"0"}, "ports": {"3"},
		"port0_sentinel": {hall.id}, "port0_iface": {"eth0"}, "port0_bpdus": {"none"},
		"port0_neighbour": {"a-switch"}, "port0_neighbour_port": {"gi1/0/7"}, "port0_dhcp": {"192.0.2.1"},
		"port1_sentinel": {office.id}, "port1_iface": {"eth0"}, "port1_bpdus": {"expected"},
		"port2_sentinel": {office.id}, "port2_iface": {"eth1"},
	}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving = %d:\n%s", resp.StatusCode, body)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}
	if _, body := s.do("GET", site+"/declared", nil, owner); !strings.Contains(body, "What each wired port should hear") || !strings.Contains(body, "a-switch port gi1/0/7") {
		t.Errorf("version 1's page doesn't show the ports:\n%s", body)
	}

	// The hall's BPDUs are drift, found as the version was approved; the
	// office's are as declared.
	if o, _, err := s.declared.Check(t.Context(), time.Now()); err != nil || o != 0 {
		t.Fatalf("the minute's check opened %d, %v; approving should have", o, err)
	}
	session := s.connect(s.makeKey(owner))
	var drift struct {
		Drift []struct {
			Part, Field, Declared string
			Observed              struct{ Item, Reported string }
		}
	}
	tool(t, session, "drift", map[string]any{"site": siteID}, &drift)
	if len(drift.Drift) != 1 || drift.Drift[0].Part != "port" || drift.Drift[0].Field != "bpdus" || drift.Drift[0].Declared != "none" ||
		drift.Drift[0].Observed.Reported != "heard, root bridge 1000.02005e005301" {
		t.Errorf("drift = %+v", drift)
	}

	// Port topology: the hall's BPDUs and its second DHCP server; not the
	// office's, which are declared.
	if o, _, err := s.alerts.Evaluate(t.Context(), time.Now()); err != nil || o != 2 {
		t.Fatalf("evaluating alerts opened %d, %v; want 2", o, err)
	}
	var alerts struct {
		Alerts []struct {
			ID, Rule, State, SentinelName string
			Observed                      struct{ Summary string }
		}
	}
	tool(t, session, "alerts", map[string]any{"site": siteID}, &alerts)
	summaries := map[string]string{}
	for _, a := range alerts.Alerts {
		if a.Rule != "port_topology" || a.SentinelName != "a-hall" {
			t.Errorf("an alert %+v", a)
		}
		summaries[a.Observed.Summary] = a.ID
	}
	bpduAlert := summaries["BPDUs arriving on eth0, where none are declared: root bridge 1000.02005e005301"]
	if bpduAlert == "" || summaries["a second DHCP server on eth0: 192.0.2.9 answered, after 192.0.2.1"] == "" {
		t.Fatalf("alerts = %v", summaries)
	}

	// Acknowledging ends it, and the same root bridge doesn't raise it
	// again: the sentinel says it again after a restart.
	if resp, _ := s.do("POST", site+"/alerts/"+bpduAlert+"/acknowledge", nil, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("acknowledging = %d", resp.StatusCode)
	}
	if err := hall.report(ev("port.bpdu_seen", "eth0", bpdu)); err != nil {
		t.Fatal(err)
	}
	if o, _, err := s.alerts.Evaluate(t.Context(), time.Now()); err != nil || o != 0 {
		t.Errorf("evaluating again opened %d, %v", o, err)
	}
	tool(t, session, "alerts", map[string]any{"site": siteID}, &alerts)
	for _, a := range alerts.Alerts {
		if a.ID == bpduAlert && a.State != "cleared" {
			t.Errorf("the acknowledged alert is %s", a.State)
		}
	}

	// Claude reads what the port heard, and the declared ports.
	var sentinel struct {
		Ports []struct {
			Iface    string
			Observed struct {
				Heard struct {
					BPDUs int `json:"bpdus"`
					LLDP  struct{ Name string }
				}
			}
		}
	}
	if msg := tool(t, session, "get_sentinel", map[string]any{"site": siteID, "sentinel": hall.id}, &sentinel); msg != "" {
		t.Fatalf("get_sentinel: %s", msg)
	}
	if len(sentinel.Ports) != 1 || sentinel.Ports[0].Observed.Heard.BPDUs != 30 || sentinel.Ports[0].Observed.Heard.LLDP.Name != "a-switch" {
		t.Errorf("get_sentinel's ports = %+v", sentinel.Ports)
	}
	var declared struct {
		Declared struct {
			Ports []struct {
				Iface, BPDUs, DHCP string
				Observed           struct{ Neighbour string }
			}
		}
	}
	tool(t, session, "declared_state", map[string]any{"site": siteID}, &declared)
	if p := declared.Declared.Ports; len(p) != 2 || p[0].BPDUs == p[1].BPDUs {
		t.Errorf("declared_state's ports = %+v", p)
	}
}
