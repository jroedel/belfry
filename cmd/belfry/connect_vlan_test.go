package main

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/jroedel/belfry/business/wire"
)

// Claude connects a sentinel to a VLAN the declared state names on its
// trunk; a VLAN it doesn't name is refused. The console offers the
// declared VLANs beside the networks.
func TestClaudeConnectsToADeclaredVLAN(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	office := s.enrolSealed(owner, site, "a-office")
	office.run(t)

	if resp, _ := s.do("POST", site+"/declared/draft", url.Values{
		"base": {"0"}, "links": {"0"}, "networks": {"0"}, "vlans": {"1"},
		"vlan0_sentinel": {office.id}, "vlan0_iface": {"eth0"}, "vlan0_id": {"20"}, "vlan0_name": {"staff"},
	}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("saving the draft failed")
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("approving failed")
	}

	var (
		mu  sync.Mutex
		got []wire.ConnectParams
	)
	office.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		if !c.Kind.Equal(wire.CommandStanceSet) {
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, nil
		}
		var set wire.StanceSet
		json.Unmarshal(c.Body, &set)
		var p wire.ConnectParams
		json.Unmarshal(set.Params, &p)
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, []wire.Item{
			ev("stance.started", "", map[string]any{"id": set.ID, "stance": "connect"}),
			ev("join.phase", "eth0.20", map[string]any{"phase": "dhcp", "ms": 40, "status": "ok"}),
			ev("join.phase", "eth0.20", map[string]any{"phase": "first_traffic", "ms": 2, "status": "ok"}),
			probe("probe.gw.ms", "gateway", "eth0.20", "connect", 1),
			ev("check.ran", "eth0.20", map[string]any{"why": "first"}),
		}
	})

	session := s.connect(s.makeKey(owner))
	args := func(vlan int) map[string]any {
		return map[string]any{"site": strings.TrimPrefix(site, "/sites/"), "sentinel": office.id, "vlan": vlan, "reason": "do staff get the printer's VLAN routes?"}
	}
	if msg := tool(t, session, "connect_sentinel", args(30), nil); !strings.Contains(msg, "VLAN 30 isn't declared on a-office's trunk ports") {
		t.Errorf("an undeclared VLAN: %q", msg)
	}
	var out connectAnswer
	if msg := tool(t, session, "connect_sentinel", args(20), &out); msg != "" {
		t.Fatalf("connect_sentinel: %s", msg)
	}
	if out.State != "connected" || len(out.Observed.Metrics) != 1 {
		t.Errorf("the answer = %+v", out)
	}
	mu.Lock()
	if len(got) != 1 || got[0].Via != "vlan" || got[0].Iface != "eth0" || got[0].VLAN != 20 || got[0].Network != "" || got[0].Path != "test" {
		t.Errorf("the sentinel was sent %+v", got)
	}
	mu.Unlock()

	if _, body := s.do("GET", site+"/sentinels/"+office.id+"/connect", nil, owner); !strings.Contains(body, `<option value="vlan:eth0:20">VLAN 20 (staff) on eth0, wired</option>`) {
		t.Errorf("the connect page doesn't offer the VLAN:\n%s", body)
	}
	resp, _ := s.do("POST", site+"/sentinels/"+office.id+"/connect", url.Values{"network": {"vlan:eth0:20"}, "minutes": {"10"}}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("connecting from the console = %d", resp.StatusCode)
	}
	for range 300 {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		hallWait()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[1].Via != "vlan" || got[1].VLAN != 20 {
		t.Errorf("the console's connect sent %+v", got)
	}
}
