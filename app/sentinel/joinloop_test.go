package sentinel

import (
	"context"
	"encoding/json/v2"
	"slices"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/wpactl"
)

// A join loop joins with each setting in turn, reports every join's
// phases as a test item of its run, and sums them up when it is done.
func TestAJoinLoopJoinsWithEachSetting(t *testing.T) {
	g := newConnectRig(t)
	l := &JoinLoopStance{C: g.c, second: time.Millisecond}
	set := g.set(t, `{"network":"a-hall","settings":[{"name":"ft on","security":"wpa2-psk","fast_roaming":true},{"name":"ft off","security":"wpa2-psk","fast_roaming":false}],"joins":2,"gap_s":5,"run":"r1"}`, "correct horse")
	set.Stance = wire.StanceJoinLoop
	if err := l.Check(set); err != nil {
		t.Fatalf("Check = %v", err)
	}

	// The radio: every join gets through, but the third, which meets a
	// wrong key.
	var keyMgmt [][]string
	go func() {
		for i := range 4 {
			n := <-g.radio.joined
			keyMgmt = append(keyMgmt, n.KeyMgmt)
			at := time.Now()
			if i == 2 {
				g.radio.events <- wpactl.Event{Kind: wpactl.Associating, BSSID: "00:00:5e:00:53:1a", FreqMHz: 2437, At: at}
				g.radio.events <- wpactl.Event{Kind: wpactl.TempDisabled, Reason: "WRONG_KEY", At: at.Add(30 * time.Millisecond)}
				continue
			}
			for j, k := range []wpactl.Kind{wpactl.Authenticating, wpactl.Associating, wpactl.Associated, wpactl.Connected} {
				g.radio.events <- wpactl.Event{Kind: k, BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, At: at.Add(time.Duration(j) * 10 * time.Millisecond)}
			}
		}
	}()

	var items []wire.Item
	if err := l.Run(t.Context(), set, func(it wire.Item) { items = append(items, it) }); err != nil {
		t.Fatalf("Run = %v", err)
	}

	var joins []wire.JoinResult
	var finished map[string]any
	for _, it := range items {
		switch {
		case it.Kind == wire.KindTest.String():
			if it.Run != "r1" || it.Type != "join" || it.Iface != "wlan0" {
				t.Errorf("a test item = %+v", it)
			}
			var r wire.JoinResult
			json.Unmarshal(it.Body, &r)
			joins = append(joins, r)
		case it.Type == "test.finished":
			json.Unmarshal(it.Body, &finished)
		}
	}
	if len(joins) != 4 {
		t.Fatalf("%d joins reported; want 4", len(joins))
	}
	for i, r := range joins {
		want := []string{"ft on", "ft on", "ft off", "ft off"}[i]
		if r.Setting != want || r.N != i%2+1 {
			t.Errorf("join %d = %s #%d; want %s", i, r.Setting, r.N, want)
		}
	}
	if ok := joins[0]; ok.Failed != "" || ok.Band != "5" || len(ok.Phases) != 5 || ok.Phases["assoc"] != 10 {
		t.Errorf("a join that got through = %+v", ok)
	}
	if bad := joins[2]; bad.Failed != "handshake" || bad.Reason != "WRONG_KEY" || bad.Band != "2.4" {
		t.Errorf("the wrong key = %+v", bad)
	}
	if !slices.Equal(keyMgmt[0], []string{"FT-PSK"}) || !slices.Equal(keyMgmt[2], []string{"WPA-PSK"}) {
		t.Errorf("joined with %v; want fast roaming, then without", keyMgmt)
	}
	if g.release.Load() != 3 || g.undone.Load() != 3 {
		t.Errorf("released %d leases and took off %d addresses; want one each per join that got an address", g.release.Load(), g.undone.Load())
	}

	settings, _ := finished["settings"].([]any)
	if len(settings) != 2 || finished["run"] != "r1" || finished["stopped"] != false {
		t.Fatalf("test.finished = %v", finished)
	}
	off := settings[1].(map[string]any)
	if off["ok"] != 1.0 || off["failed_in"].(map[string]any)["handshake"] != 1.0 {
		t.Errorf("the second setting's summary = %v", off)
	}
}

// A join loop stopped early still sums up what it did.
func TestAStoppedJoinLoopStillSumsUp(t *testing.T) {
	g := newConnectRig(t)
	l := &JoinLoopStance{C: g.c, second: time.Second}
	set := g.set(t, `{"network":"a-hall","settings":[{"name":"as offered","security":"open"}],"joins":20,"gap_s":60,"run":"r2"}`, "")

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-g.radio.joined
		for _, k := range []wpactl.Kind{wpactl.Associating, wpactl.Associated, wpactl.Connected} {
			g.radio.events <- wpactl.Event{Kind: k, BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180}
		}
	}()
	items := make(chan wire.Item, 8)
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx, set, func(it wire.Item) { items <- it }) }()

	if it := <-items; it.Kind != wire.KindTest.String() {
		t.Fatalf("first item = %+v", it)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	it := <-items
	var body map[string]any
	json.Unmarshal(it.Body, &body)
	if it.Type != "test.finished" || body["stopped"] != true {
		t.Errorf("after stopping: %s %v", it.Type, body)
	}
}

// What a join loop can't do is refused before it starts.
func TestAJoinLoopRefusesWhatItCantDo(t *testing.T) {
	g := newConnectRig(t)
	l := &JoinLoopStance{C: g.c}
	for name, params := range map[string]string{
		"no run":             `{"network":"a-hall","settings":[{"name":"a"}],"joins":2,"gap_s":5}`,
		"three settings":     `{"network":"a-hall","settings":[{"name":"a"},{"name":"b"},{"name":"c"}],"joins":2,"gap_s":5,"run":"r"}`,
		"21 joins":           `{"network":"a-hall","settings":[{"name":"a"}],"joins":21,"gap_s":5,"run":"r"}`,
		"joins too close":    `{"network":"a-hall","settings":[{"name":"a"}],"joins":2,"gap_s":2,"run":"r"}`,
		"a password missing": `{"network":"a-hall","settings":[{"name":"a","security":"wpa2-psk"}],"joins":2,"gap_s":5,"run":"r"}`,
	} {
		if err := l.Check(g.set(t, params, "")); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
