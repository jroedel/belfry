package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Claude proposes a segmentation run on the trunk the site declares
// VLANs on; once an admin approves it, the sentinel is sent those VLANs
// and their targets. Its results open drift where the guests' VLAN reaches
// the printer it mustn't, which raises the urgent alert; the next run,
// finding it blocked, clears both.
func TestSegmentationFindsWhatTheFirewallLetsThrough(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	office := s.enrolSealed(owner, site, "a-office")
	office.run(t)

	resp, body := s.do("POST", site+"/declared/draft", url.Values{
		"base": {"0"}, "links": {"0"}, "networks": {"0"}, "vlans": {"2"},
		"vlan0_sentinel": {office.id}, "vlan0_iface": {"eth0"}, "vlan0_id": {"20"}, "vlan0_name": {"staff"},
		"vlan0_subnet": {"192.0.2.0/24"}, "vlan0_gateway": {"192.0.2.1"}, "vlan0_must": {"internet"}, "vlan0_must_not": {"vlan 30"},
		"vlan1_sentinel": {office.id}, "vlan1_iface": {"eth0"}, "vlan1_id": {"30"}, "vlan1_name": {"guests"},
		"vlan1_must": {"internet"}, "vlan1_must_not": {"vlan 20, printer.example.org:631"},
	}, owner)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("saving the draft = %d:\n%s", resp.StatusCode, body)
	}
	if resp, _ := s.do("POST", site+"/declared/approve", url.Values{"authorised": {"1"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("approving failed")
	}

	// The sentinel's runs: the printer answers from the guests' VLAN the
	// first time, and is filtered the second.
	var (
		mu    sync.Mutex
		sent  []wire.SegmentationParams
		fixed bool
	)
	office.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		if !c.Kind.Equal(wire.CommandStanceSet) {
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, nil
		}
		var set wire.StanceSet
		json.Unmarshal(c.Body, &set)
		var p wire.SegmentationParams
		json.Unmarshal(set.Params, &p)
		mu.Lock()
		sent = append(sent, p)
		printer := map[bool]string{false: "reachable", true: "filtered"}[fixed]
		mu.Unlock()

		vlan := func(r wire.SegVLANResult) wire.Item {
			b, _ := json.Marshal(r)
			return wire.Item{Kind: "test", Type: "vlan", Iface: "eth0", Run: p.Run, Stance: "segmentation", Body: jsontext.Value(b)}
		}
		fin := ev("test.finished", "eth0", map[string]any{"run": p.Run, "vlans": 2})
		fin.Run = p.Run
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, []wire.Item{
			vlan(wire.SegVLANResult{VLAN: 20, Iface: "eth0.20", Addr: "192.0.2.10/24", Gateway: "192.0.2.1", Tries: []wire.SegTry{
				{Target: "internet", Want: "must", Got: "reachable", Pass: true},
				{Target: "vlan 30", Want: "must_not", Why: "VLAN 30's gateway isn't declared, and this run hasn't been on VLAN 30 yet"},
			}}),
			vlan(wire.SegVLANResult{VLAN: 30, Iface: "eth0.30", Addr: "198.51.100.10/24", Gateway: "198.51.100.1", Tries: []wire.SegTry{
				{Target: "internet", Want: "must", Got: "reachable", Pass: true},
				{Target: "vlan 20", Want: "must_not", Got: "filtered", Addr: "192.0.2.1", Pass: true},
				{Target: "printer.example.org:631", Want: "must_not", Got: printer, Addr: "192.0.2.10:631", Pass: printer != "reachable"},
			}}),
			fin,
			ev("stance.ended", "", map[string]any{"id": set.ID, "stance": "segmentation", "why": "finished"}),
		}
	})

	session := s.connect(s.makeKey(owner))
	var proposed struct{ Proposal struct{ ID string } }
	if msg := tool(t, session, "propose_stance", map[string]any{"site": siteID, "sentinel": office.id, "stance": "segmentation",
		"reasoning": "a guest said the printer's page opened from the guest network", "effect": "e"}, &proposed); msg != "" {
		t.Fatalf("propose_stance: %s", msg)
	}
	if _, body := s.do("GET", site+"/proposals/"+proposed.Proposal.ID, nil, owner); !strings.Contains(body, "each declared VLAN in turn") {
		t.Errorf("the proposal page:\n%s", body)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+proposed.Proposal.ID+"/approve", nil, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving = %d", resp.StatusCode)
	}

	finished := func(n int) string {
		t.Helper()
		var runs struct {
			Runs []struct{ ID, Kind, State string }
		}
		for range 300 {
			tool(t, session, "test_runs", map[string]any{"site": siteID}, &runs)
			if len(runs.Runs) >= n && runs.Runs[0].State == "finished" {
				return runs.Runs[0].ID
			}
			hallWait()
		}
		t.Fatalf("no finished run number %d: %+v", n, runs)
		return ""
	}
	run := finished(1)

	mu.Lock()
	p := sent[0]
	mu.Unlock()
	if p.Iface != "eth0" || len(p.VLANs) != 2 || p.VLANs[0].Gateway != "192.0.2.1" || len(p.VLANs[1].MustNot) != 2 ||
		p.VLANs[1].MustNot[1].Host != "printer.example.org" || p.VLANs[1].MustNot[1].Port != 631 || p.VLANs[1].MustNot[1].Label != "printer.example.org:631" {
		t.Errorf("the run's parameters = %+v", p)
	}

	var drift struct {
		Drift []struct {
			Part, Field, Declared, State string
			Observed                     struct{ Item, Reported string }
		}
	}
	// The run is judged once its batch is stored, a moment after it reads
	// as finished.
	for range 300 {
		if tool(t, session, "drift", map[string]any{"site": siteID}, &drift); len(drift.Drift) > 0 {
			break
		}
		hallWait()
	}
	if len(drift.Drift) != 1 || drift.Drift[0].Part != "reachability" || drift.Drift[0].Field != "must not reach" ||
		drift.Drift[0].Observed.Item != "eth0 vlan 30 → printer.example.org:631" || drift.Drift[0].Observed.Reported != "reachable (192.0.2.10:631)" {
		t.Fatalf("drift after the first run = %+v", drift)
	}

	// The urgent alert, at once rather than after the drift rule's wait.
	if o, _, err := s.alerts.Evaluate(t.Context(), time.Now()); err != nil || o != 1 {
		t.Errorf("evaluating alerts opened %d, %v", o, err)
	}
	var alerts struct {
		Alerts []struct {
			Rule     string
			Urgent   bool
			Observed struct{ Summary string }
		}
	}
	tool(t, session, "alerts", map[string]any{"site": siteID}, &alerts)
	if len(alerts.Alerts) != 1 || alerts.Alerts[0].Rule != "segmentation_broken" || !alerts.Alerts[0].Urgent ||
		!strings.Contains(alerts.Alerts[0].Observed.Summary, "segmentation broken: eth0 vlan 30 → printer.example.org:631") {
		t.Errorf("alerts = %+v", alerts)
	}

	// The minute sweep leaves a run's drift alone.
	if _, c, err := s.declared.Check(t.Context(), time.Now()); err != nil || c != 0 {
		t.Errorf("the minute sweep cleared %d, %v", c, err)
	}

	if _, body := s.do("GET", site+"/runs/"+run, nil, owner); !strings.Contains(body, "printer.example.org:631") || !strings.Contains(body, "not as declared") ||
		!strings.Contains(body, "not tried: VLAN 30") || !strings.Contains(body, "192.0.2.10/24") {
		t.Errorf("the run's page:\n%s", body)
	}
	if _, body := s.do("GET", site+"/sentinels/"+office.id+"/segmentation", nil, owner); !strings.Contains(body, "printer.example.org:631") || !strings.Contains(body, "Start the run") {
		t.Errorf("the segmentation form:\n%s", body)
	}

	// The printer is fixed; a run from the console finds it blocked.
	mu.Lock()
	fixed = true
	mu.Unlock()
	if resp, _ := s.do("POST", site+"/sentinels/"+office.id+"/segmentation", url.Values{"reason": {"after the firewall change"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("starting a run from the console = %d", resp.StatusCode)
	}
	finished(2)
	for range 300 {
		if tool(t, session, "drift", map[string]any{"site": siteID}, &drift); len(drift.Drift) == 1 && drift.Drift[0].State == "cleared" {
			break
		}
		hallWait()
	}
	if len(drift.Drift) != 1 || drift.Drift[0].State != "cleared" {
		t.Errorf("drift after the second run = %+v", drift)
	}
	if _, c, err := s.alerts.Evaluate(t.Context(), time.Now()); err != nil || c != 1 {
		t.Errorf("evaluating alerts cleared %d, %v", c, err)
	}

	// Claude can't start one directly, and a sentinel with no declared
	// VLANs can't run one.
	hall := s.enrolSealed(owner, site, "a-hall")
	if msg := tool(t, session, "propose_stance", map[string]any{"site": siteID, "sentinel": hall.id, "stance": "segmentation", "reasoning": "r", "effect": "e"}, &proposed); msg != "" {
		t.Fatalf("propose_stance: %s", msg)
	}
	if resp, body := s.do("POST", site+"/proposals/"+proposed.Proposal.ID+"/approve", nil, owner); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "names no VLANs on a-hall") {
		t.Errorf("approving a run on a sentinel with no VLANs = %d:\n%s", resp.StatusCode, body)
	}
}
