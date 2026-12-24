package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/jroedel/belfry/business/wire"
)

// Claude proposes a walkabout and a place; an admin approves both and
// carries the sentinel about, tapping places on the walkabout page. Each
// tap reaches the sentinel as place.tag, the samples it stamps come out by
// place, an undone tag counts for the place before it, and End stops it.
func TestAWalkaboutMapsSignalByPlace(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	siteID := strings.TrimPrefix(site, "/sites/")
	hall := s.enrolSealed(owner, site, "a-hall")
	hall.run(t)

	var (
		mu   sync.Mutex
		set  wire.StanceSet
		tags []wire.PlaceTag
	)
	hall.answering(func(c wire.Command) (wire.Ack, []wire.Item) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case c.Kind.Equal(wire.CommandStanceSet):
			json.Unmarshal(c.Body, &set)
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeAccepted}, nil
		case c.Kind.Equal(wire.CommandPlaceTag):
			var tag wire.PlaceTag
			json.Unmarshal(c.Body, &tag)
			tags = append(tags, tag)
		case c.Kind.Equal(wire.CommandStanceStop):
			// As the sentinel does: its summary, an event naming the run,
			// then the stance's end.
			var wp wire.WalkaboutParams
			json.Unmarshal(set.Params, &wp)
			fin := ev("test.finished", "wlan0", map[string]any{"run": wp.Run, "samples": 7, "scans": 0})
			fin.Run = wp.Run
			return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, []wire.Item{fin, ev("stance.ended", "", map[string]any{"id": set.ID, "stance": "walkabout", "why": "stopped"})}
		}
		return wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}, nil
	})
	// tagged waits for the n-th place.tag and returns it.
	tagged := func(n int) wire.PlaceTag {
		t.Helper()
		for range 300 {
			mu.Lock()
			if len(tags) >= n {
				tag := tags[n-1]
				mu.Unlock()
				return tag
			}
			mu.Unlock()
			hallWait()
		}
		t.Fatalf("no place.tag number %d", n)
		return wire.PlaceTag{}
	}

	// The site's places, from its page.
	if resp, _ := s.do("POST", site+"/places", url.Values{"names": {"kitchen, hall upstairs , Kitchen"}}, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("adding places = %d", resp.StatusCode)
	}

	session := s.connect(s.makeKey(owner))
	var proposed struct{ Proposal struct{ ID, State string } }
	if msg := tool(t, session, "propose_places", map[string]any{"site": siteID, "places": []string{"cellar", "kitchen"}, "reasoning": "the cellar is where the tablets lose Wi-Fi"}, &proposed); msg != "" {
		t.Fatalf("propose_places: %s", msg)
	}
	if resp, _ := s.do("POST", site+"/proposals/"+proposed.Proposal.ID+"/approve", nil, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approving the places = %d", resp.StatusCode)
	}
	var status struct{ Places []string }
	if tool(t, session, "site_status", map[string]any{"site": siteID}, &status); strings.Join(status.Places, "|") != "kitchen|hall upstairs|cellar" {
		t.Errorf("places = %q", status.Places)
	}

	if msg := tool(t, session, "propose_stance", map[string]any{"site": siteID, "sentinel": hall.id, "stance": "walkabout", "minutes": 5, "reasoning": "r", "effect": "e"}, &proposed); !strings.Contains(msg, "10 to 60 minutes") {
		t.Errorf("a 5-minute walkabout: %q", msg)
	}
	if msg := tool(t, session, "propose_stance", map[string]any{"site": siteID, "sentinel": hall.id, "stance": "walkabout", "minutes": 20,
		"reasoning": "the tablets drop in the cellar; a walk shows where the signal goes", "effect": "an admin carries a-hall through the house for 20 minutes"}, &proposed); msg != "" {
		t.Fatalf("propose_stance: %s", msg)
	}
	resp, _ := s.do("POST", site+"/proposals/"+proposed.Proposal.ID+"/approve", nil, owner)
	walk := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(walk, site+"/runs/") {
		t.Fatalf("approving the walkabout = %d, to %q", resp.StatusCode, walk)
	}
	runID := strings.TrimPrefix(walk, site+"/runs/")

	sample := func(tag string, signal int) wire.Item {
		b, _ := json.Marshal(wire.WalkSample{Tag: tag, Associated: true, SSID: "a-hall", BSSID: "02:00:00:00:00:0" + map[bool]string{true: "1", false: "2"}[signal > -65], Band: "5", Channel: 36, SignalDBm: signal, TxMbps: 200})
		return wire.Item{Kind: "test", Type: "sample", Iface: "wlan0", Run: runID, Stance: "walkabout", Body: jsontext.Value(b)}
	}
	tap := func(place string, extra url.Values) {
		t.Helper()
		form := url.Values{"place": {place}}
		maps.Copy(form, extra)
		if resp, _ := s.do("POST", walk+"/tag", form, owner); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("tapping %s = %d", place, resp.StatusCode)
		}
	}

	if _, body := s.do("GET", walk, nil, owner); !strings.Contains(body, `value="cellar"`) || !strings.Contains(body, "data-live") || !strings.Contains(body, "End the walkabout") {
		t.Errorf("the walkabout page:\n%s", body)
	}
	if err := hall.report(sample("", -50)); err != nil {
		t.Fatal(err)
	}

	tap("kitchen", nil)
	kitchen := tagged(1)
	if kitchen.Place != "kitchen" || kitchen.Run != runID || kitchen.Tag == "" {
		t.Fatalf("the kitchen's place.tag = %+v", kitchen)
	}
	tap("cellar", nil)
	cellar := tagged(2)
	tap("attic", url.Values{"add": {"1"}})
	attic := tagged(3)
	if err := hall.report(sample(kitchen.Tag, -52), sample(kitchen.Tag, -58), sample(kitchen.Tag, -55),
		sample(cellar.Tag, -78), sample(cellar.Tag, -84), sample(attic.Tag, -88)); err != nil {
		t.Fatal(err)
	}

	// The attic was a mistake: undone, its sample counts for the cellar,
	// and the sentinel is told it is in the cellar again.
	_, page := s.do("GET", walk+"/live", nil, owner)
	undo := between(page, `action="`+walk+`/tags/`, `/undo"`)
	if undo == "" || !strings.Contains(page, "now in <strong>attic</strong>") {
		t.Fatalf("the live part:\n%s", page)
	}
	if resp, _ := s.do("POST", walk+"/tags/"+undo+"/undo", nil, owner); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("undo = %d", resp.StatusCode)
	}
	if again := tagged(4); again.Tag != cellar.Tag || again.Place != "cellar" {
		t.Errorf("after the undo, place.tag = %+v; want the cellar's again", again)
	}
	if resp, _ := s.do("POST", walk+"/tags/"+undo+"/undo", nil, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("undoing twice = %d", resp.StatusCode)
	}

	var run struct {
		Run     struct{ Kind, State string }
		Samples []any
		ByPlace []struct {
			Place    string
			Observed struct {
				Samples, MedianDBm, MinDBm int `json:",omitzero"`
				BSSIDs                     []string
			}
		} `json:"by_place"`
		Tags []struct {
			Place  string
			Undone string `json:"undone_at"`
		} `json:"tags"`
	}
	tool(t, session, "get_test_run", map[string]any{"site": siteID, "run": runID}, &run)
	got := map[string][2]int{}
	for _, p := range run.ByPlace {
		got[p.Place] = [2]int{p.Observed.Samples, p.Observed.MedianDBm}
	}
	if run.Run.Kind != "walkabout" || len(run.Samples) != 0 || len(run.ByPlace) != 3 ||
		got[""] != [2]int{1, -50} || got["kitchen"] != [2]int{3, -55} || got["cellar"] != [2]int{3, -84} {
		t.Errorf("get_test_run = %+v", run)
	}
	if len(run.Tags) != 3 || run.Tags[2].Place != "attic" || run.Tags[2].Undone == "" {
		t.Errorf("tags = %+v", run.Tags)
	}
	tool(t, session, "get_test_run", map[string]any{"site": siteID, "run": runID, "samples": true}, &run)
	if len(run.Samples) != 7 {
		t.Errorf("with samples: %d of them", len(run.Samples))
	}

	if _, body := s.do("GET", walk, nil, owner); !strings.Contains(body, "<svg") || !strings.Contains(body, "cellar: median -84 dBm, -88 to -78") || !strings.Contains(body, "<s>attic</s>") {
		t.Errorf("the walkabout's results:\n%s", body)
	}
	if _, body := s.do("GET", site, nil, owner); !strings.Contains(body, "attic") {
		t.Errorf("the attic, added on the spot, isn't among the site's places")
	}

	// End stops it, and the page stays, without its buttons.
	resp, _ = s.do("POST", site+"/sentinels/"+hall.id+"/stop-stance", url.Values{"run": {runID}}, owner)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || loc != walk {
		t.Errorf("End = %d, to %q", resp.StatusCode, loc)
	}
	for range 300 {
		if _, body := s.do("GET", walk+"/live", nil, owner); strings.Contains(body, "Ended") {
			break
		}
		hallWait()
	}
	if _, body := s.do("GET", walk, nil, owner); strings.Contains(body, "End the walkabout") || !strings.Contains(body, "Ended") {
		t.Errorf("the ended walkabout's page:\n%s", body)
	}
	if resp, _ := s.do("POST", walk+"/tag", url.Values{"place": {"kitchen"}}, owner); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("tapping after the end = %d", resp.StatusCode)
	}
	// The page says "Ended" as soon as the stance stops, but the run is
	// "finished" only once the sentinel's summary has come in through its
	// outbox, a moment later (sentinelbus.TestRun.State). Waiting for
	// "Ended" above and asserting "finished" here once was a race that CI
	// lost now and then (#92), so wait for the state this asserts.
	for range 300 {
		if tool(t, session, "get_test_run", map[string]any{"site": siteID, "run": runID}, &run); run.Run.State == "finished" {
			break
		}
		hallWait()
	}
	if run.Run.State != "finished" {
		t.Errorf("the walkabout after its summary is %q; want finished", run.Run.State)
	}

}

// between is the text in s after the first before and up to after.
func between(s, before, after string) string {
	_, rest, ok := strings.Cut(s, before)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, after)
	return v
}
