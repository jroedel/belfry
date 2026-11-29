package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Claude runs a join loop: the sentinel's joins arrive as the run's
// samples, its summary finishes the run, and the console shows both; a
// test item naming a run that isn't its sentinel's is dropped, and a
// fourth loop in an hour is refused.
func TestClaudeRunsAJoinLoop(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall := s.enrolSealed(owner, site, "a-hall")
	hall.run(t)
	s.declareNetworks(owner, site)
	if resp, _ := s.do("POST", site+"/passwords", url.Values{"ssid": {"HOME-MAIN"}, "password": {"correct horse battery"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("saving the password failed")
	}

	// The sentinel runs each loop at once: two joins a setting, one of
	// them failing, then its summary.
	hall.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		if !c.Kind.Equal(wire.CommandStanceSet) {
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, nil
		}
		var set wire.StanceSet
		json.Unmarshal(c.Body, &set)
		var p wire.JoinLoopParams
		json.Unmarshal(set.Params, &p)
		var items []wire.Item
		for _, setting := range p.Settings {
			for n := range p.Joins {
				r := wire.JoinResult{Setting: setting.Name, N: n + 1, Band: "5", Phases: map[string]int{"auth": 12, "assoc": 8, "handshake": 40}, TotalMS: 60}
				if setting.Name == "ft off" && n == 1 {
					r.Failed, r.Reason = "handshake", "WRONG_KEY"
				}
				b, _ := json.Marshal(r)
				items = append(items, wire.Item{Kind: "test", Type: "join", Iface: "wlan1", Run: p.Run, Body: jsontext.Value(b)})
			}
		}
		items = append(items,
			wire.Item{Kind: "test", Type: "join", Run: "00000000-0000-7000-8000-000000000001", Body: jsontext.Value(`{}`)},
			ev("test.finished", "wlan1", map[string]any{"run": p.Run, "stopped": false, "settings": []map[string]any{
				{"name": "ft on", "joins": 2, "ok": 2, "median_ms": map[string]int{"total": 60, "auth": 12}},
				{"name": "ft off", "joins": 2, "ok": 1, "failed_in": map[string]int{"handshake": 1}, "median_ms": map[string]int{"total": 60}},
			}}),
			ev("stance.ended", "", map[string]any{"id": set.ID, "stance": "join_loop", "why": "finished"}),
		)
		for i := range items {
			if items[i].Type == "test.finished" {
				items[i].Run = p.Run
			}
		}
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, items
	})

	session := s.connect(s.makeKey(owner))
	args := map[string]any{
		"site": siteID, "sentinel": hall.id, "network": "HOME-MAIN", "joins": 2, "gap_s": 5,
		"settings": []map[string]any{{"name": "ft on", "fast_roaming": true}, {"name": "ft off", "fast_roaming": false}},
		"reason":   "is fast roaming why joins are slow?",
	}
	var started struct {
		Run struct{ ID, State, URL string }
	}
	if msg := tool(t, session, "join_loop", args, &started); msg != "" || started.Run.ID == "" || started.Run.State != "running" {
		t.Fatalf("join_loop = %q, %+v", msg, started)
	}

	var run struct {
		Run struct {
			State    string
			Observed struct{ Summary map[string]any }
		}
		Samples []struct {
			Type     string
			Observed struct{ Body wire.JoinResult }
		}
	}
	for range 200 {
		tool(t, session, "get_test_run", map[string]any{"site": siteID, "run": started.Run.ID}, &run)
		if run.Run.State == "finished" {
			break
		}
		hallWait()
	}
	if run.Run.State != "finished" || len(run.Samples) != 4 || run.Run.Observed.Summary == nil {
		t.Fatalf("get_test_run = %+v; want it finished, with its 4 joins and its summary", run)
	}
	if bad := run.Samples[3].Observed.Body; bad.Setting != "ft off" || bad.Failed != "handshake" {
		t.Errorf("the last join = %+v", bad)
	}

	var list struct{ Runs []struct{ ID, Kind string } }
	if tool(t, session, "test_runs", map[string]any{"site": siteID, "sentinel": hall.id}, &list); len(list.Runs) != 1 || list.Runs[0].Kind != "join_loop" {
		t.Errorf("test_runs = %+v", list)
	}

	runPage := site + "/runs/" + started.Run.ID
	if _, body := s.do("GET", runPage, nil, owner); !strings.Contains(body, "2 of 2") || !strings.Contains(body, "1 in handshake") || !strings.Contains(body, "failed in handshake: WRONG_KEY") {
		t.Errorf("the run's page:\n%s", body)
	}
	if _, body := s.do("GET", site+"/sentinels/"+hall.id, nil, owner); !strings.Contains(body, runPage) {
		t.Errorf("the sentinel page doesn't list the run:\n%s", body)
	}

	// Two more loops are allowed in the hour; a fourth is not.
	for i := range 2 {
		if msg := tool(t, session, "join_loop", args, &started); msg != "" {
			t.Fatalf("loop %d: %s", i+2, msg)
		}
	}
	if msg := tool(t, session, "join_loop", args, &started); !strings.Contains(msg, "3 join loops") {
		t.Errorf("a fourth join loop: %q; want it refused", msg)
	}

	// A person isn't held to Claude's count, and the console's form starts one.
	if _, body := s.do("GET", site+"/sentinels/"+hall.id+"/join-loop", nil, owner); !strings.Contains(body, "Compare with a second setting") {
		t.Errorf("the join loop form:\n%s", body)
	}
	resp, _ := s.do("POST", site+"/sentinels/"+hall.id+"/join-loop", url.Values{
		"network": {"HOME-GUEST"}, "joins": {"3"}, "gap_s": {"5"}, "s0_name": {"as offered"},
	}, owner)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "/runs/") {
		t.Errorf("the console's join loop = %d, to %q", resp.StatusCode, loc)
	}
}

// hallWait gives the fake sentinel's goroutine a moment to report.
func hallWait() { time.Sleep(10 * time.Millisecond) }
