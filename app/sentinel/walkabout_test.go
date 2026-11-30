package sentinel

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/wifi"
)

// walkRadio is a radio carried about: its station changes as the test
// says, from another goroutine than the walkabout's.
type walkRadio struct {
	mu    sync.Mutex
	st    wifi.Station
	scans int
}

func (w *walkRadio) Interfaces() ([]string, error) { return []string{"wlan0", "wlan1"}, nil }
func (w *walkRadio) Station(name string) (wifi.Station, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if name != "wlan0" {
		return wifi.Station{Iface: name}, nil
	}
	return w.st, nil
}
func (w *walkRadio) AccessPoints(string) ([]wifi.AP, error) {
	return []wifi.AP{
		{SSID: "a-hall", BSSID: "02:00:00:00:00:01", FreqMHz: 5180, SignalDBm: -61},
		{SSID: "a-hall", BSSID: "02:00:00:00:00:02", FreqMHz: 2412, SignalDBm: -74},
	}, nil
}
func (w *walkRadio) Scan(context.Context, string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.scans++
	return nil
}
func (w *walkRadio) Radio(name string) (wifi.Radio, error) { return wifi.Radio{Iface: name}, nil }
func (w *walkRadio) Close() error                          { return nil }

func (w *walkRadio) move(signal, retries int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.st.SignalDBm, w.st.Retries = signal, retries
}

// A walkabout samples the radio that is attached, scans now and then, and
// stamps both with the place a person tagged; it sums up when it ends.
// place.tag reaches it only while it is the walkabout running.
func TestAWalkaboutSamplesByPlace(t *testing.T) {
	g := newStanceRig(t)
	radio := &walkRadio{st: wifi.Station{Iface: "wlan0", Associated: true, SSID: "a-hall", BSSID: "02:00:00:00:00:01", FreqMHz: 5180, SignalDBm: -55, TxMbps: 390, Retries: 100}}
	walk := &WalkaboutStance{Log: g.r.Log, WiFi: radio, second: 5 * time.Millisecond, scanEvery: 4}
	g.r.Stances[wire.StanceWalkabout] = walk

	ack := func(t wire.PlaceTag) wire.Ack {
		body, _ := json.Marshal(t)
		a, _ := g.r.do(context.Background(), wire.Command{ID: "tag-1", Kind: wire.CommandPlaceTag, Body: body}, nil)
		return a
	}
	if a := ack(wire.PlaceTag{Run: "r1", Tag: "t1", Place: "kitchen"}); a.Outcome != wire.OutcomeRefused || !strings.Contains(a.Reason, "no walkabout") {
		t.Errorf("a tag with no walkabout running = %+v", a)
	}

	for _, bad := range []string{`{}`, `{"run":"r1","iface":"eth9"}`} {
		set := wire.StanceSet{ID: "w0", Stance: wire.StanceWalkabout, Params: []byte(bad), Until: time.Now().Add(time.Hour)}
		if why := g.r.startStance(t.Context(), set); why == "" {
			t.Errorf("a walkabout with %s was accepted", bad)
		}
	}

	set := wire.StanceSet{ID: "w1", Stance: wire.StanceWalkabout, Params: []byte(`{"run":"r1"}`), Until: time.Now().Add(time.Hour).UTC(), Audit: "a"}
	if why := g.r.startStance(t.Context(), set); why != "" {
		t.Fatalf("refused: %s", why)
	}
	g.said(t, "stance.started")

	samples := func(tag string) []wire.WalkSample {
		g.mu.Lock()
		defer g.mu.Unlock()
		var out []wire.WalkSample
		for _, it := range g.items {
			var s wire.WalkSample
			if it.Type == "sample" && json.Unmarshal(it.Body, &s) == nil && s.Tag == tag {
				if it.Run != "r1" || it.Kind != wire.KindTest.String() || it.Stance != "walkabout" || it.Iface != "wlan0" {
					t.Fatalf("a sample item = %+v", it)
				}
				out = append(out, s)
			}
		}
		return out
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no %s within 2 s", what)
			}
		}
	}

	waitFor("untagged samples", func() bool { return len(samples("")) >= 2 })
	if a := ack(wire.PlaceTag{Run: "r0", Tag: "t1", Place: "kitchen"}); a.Outcome != wire.OutcomeRefused {
		t.Errorf("a tag for another walkabout = %+v", a)
	}
	if a := ack(wire.PlaceTag{Run: "r1", Tag: "t1", Place: "kitchen"}); a.Outcome != wire.OutcomeDone {
		t.Errorf("a tag for this walkabout = %+v", a)
	}
	radio.move(-71, 130)
	waitFor("a sample in the kitchen at -71", func() bool {
		for _, s := range samples("t1") {
			if s.SignalDBm == -71 {
				return true
			}
		}
		return false
	})
	waitFor("a scan", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, it := range g.items {
			if it.Type == "scan" {
				return true
			}
		}
		return false
	})

	g.r.stopStance("w1")
	// An event naming its run, which is what belfry finishes a run on.
	waitFor("test.finished as an event", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return slices.ContainsFunc(g.items, func(it wire.Item) bool {
			return it.Type == "test.finished" && it.Kind == wire.KindEvent.String() && it.Run == "r1"
		})
	})
	end := g.said(t, "test.finished")
	if end["run"] != "r1" || end["samples"].(float64) < 3 || end["scans"].(float64) < 1 {
		t.Errorf("test.finished = %v", end)
	}

	first := samples("")[0]
	if !first.Associated || first.SSID != "a-hall" || first.Band != "5" || first.Channel != 36 || first.TxMbps != 390 || first.Retries != 0 {
		t.Errorf("the first sample = %+v", first)
	}
	retried := false
	for _, s := range samples("t1") {
		retried = retried || s.Retries == 30
	}
	if !retried {
		t.Errorf("no sample counted the 30 retries since the one before: %+v", samples("t1"))
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	for _, it := range g.items {
		if it.Type != "scan" {
			continue
		}
		var sc struct {
			Tag string      `json:"tag"`
			APs []scannedAP `json:"aps"`
		}
		if err := json.Unmarshal(it.Body, &sc); err != nil || len(sc.APs) != 2 || sc.APs[0].SignalDBm != -61 {
			t.Errorf("a scan = %s (%v)", it.Body, err)
		}
	}
}
