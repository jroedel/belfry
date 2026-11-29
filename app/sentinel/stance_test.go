package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// fakeStance runs until its context ends, or until finish is closed, when
// it returns err.
type fakeStance struct {
	finish chan struct{}
	err    error
	runs   chan wire.StanceSet
}

func (f *fakeStance) Run(ctx context.Context, set wire.StanceSet, emit func(wire.Item)) error {
	f.runs <- set
	select {
	case <-ctx.Done():
		return nil
	case <-f.finish:
		return f.err
	}
}

type stanceRig struct {
	r     *Runner
	fake  *fakeStance
	mu    sync.Mutex
	items []wire.Item
}

func newStanceRig(t *testing.T) *stanceRig {
	t.Helper()
	base, _ := url.Parse("http://belfry.example.org")
	g := &stanceRig{fake: &fakeStance{finish: make(chan struct{}), runs: make(chan wire.StanceSet, 4)}}
	g.r = &Runner{
		Log: slog.New(slog.DiscardHandler), Client: NewClient(base, Identity{}), Dir: t.TempDir(), Version: "v0.0.0-test",
		Stances: map[wire.Stance]StanceRunner{wire.StanceConnect: g.fake},
	}
	g.r.stanceEmit = func(it wire.Item) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.items = append(g.items, it)
	}
	g.r.contact()
	return g
}

// said waits for a stance event of typ and returns its body.
func (g *stanceRig) said(t *testing.T, typ string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		for i, it := range g.items {
			if it.Type == typ {
				g.items = append(g.items[:i:i], g.items[i+1:]...)
				g.mu.Unlock()
				var body map[string]any
				if err := json.Unmarshal(it.Body, &body); err != nil {
					t.Fatal(err)
				}
				return body
			}
		}
		g.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("no %s within 2 s", typ)
	return nil
}

func connectFor(id string, d time.Duration) wire.StanceSet {
	return wire.StanceSet{ID: id, Stance: wire.StanceConnect, Until: time.Now().Add(d).UTC(), Audit: "a"}
}

// A stance starts, is reported in batches and keeps an update waiting,
// and a stop ends it at once.
func TestAStanceStartsAndStops(t *testing.T) {
	g := newStanceRig(t)
	ctx := t.Context()

	if why := g.r.startStance(ctx, connectFor("s1", time.Hour)); why != "" {
		t.Fatalf("refused: %s", why)
	}
	<-g.fake.runs
	if b := g.said(t, "stance.started"); b["id"] != "s1" || b["stance"] != "connect" {
		t.Errorf("stance.started = %v", b)
	}
	if cur := g.r.currentStance(); cur == nil || cur.ID != "s1" || !g.r.StanceActive() {
		t.Fatalf("current stance = %+v", cur)
	}
	if _, err := os.Stat(filepath.Join(g.r.Dir, stanceFile)); err != nil {
		t.Errorf("the stance's file: %v", err)
	}

	// The same command again, as belfry sends it until it hears back.
	if why := g.r.startStance(ctx, connectFor("s1", time.Hour)); why != "" {
		t.Errorf("the same stance again was refused: %s", why)
	}

	g.r.stopStance("s1")
	if b := g.said(t, "stance.ended"); b["why"] != "stopped" {
		t.Errorf("stance.ended = %v", b)
	}
	if g.r.StanceActive() || g.r.currentStance() != nil {
		t.Error("still active after the stop")
	}
	if _, err := os.Stat(filepath.Join(g.r.Dir, stanceFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stance's file after the stop: %v", err)
	}
}

// A stance ends at its time, when it finishes, and when a new one replaces
// it; one it can't run is refused.
func TestAStanceEndsByItself(t *testing.T) {
	g := newStanceRig(t)
	ctx := t.Context()

	g.r.startStance(ctx, connectFor("s1", 30*time.Millisecond))
	<-g.fake.runs
	if b := g.said(t, "stance.reverted"); b["why"] != "timer" {
		t.Errorf("at its time = %v", b)
	}

	g.r.startStance(ctx, connectFor("s2", time.Hour))
	<-g.fake.runs
	g.r.startStance(ctx, connectFor("s3", time.Hour))
	<-g.fake.runs
	if b := g.said(t, "stance.ended"); b["id"] != "s2" || b["why"] != "stopped" {
		t.Errorf("replaced = %v", b)
	}
	if cur := g.r.currentStance(); cur == nil || cur.ID != "s3" {
		t.Errorf("after replacing, current = %+v", cur)
	}

	g.fake.err = errors.New("the radio went away")
	close(g.fake.finish)
	if b := g.said(t, "stance.ended"); b["id"] != "s3" || b["why"] != "finished" || b["error"] != "the radio went away" {
		t.Errorf("finished = %v", b)
	}

	for name, set := range map[string]wire.StanceSet{
		"a stance it has no runner for": {ID: "x", Stance: wire.StanceWalkabout, Until: time.Now().Add(time.Hour)},
		"passive, which isn't active":   {ID: "x", Stance: wire.StancePassive, Until: time.Now().Add(time.Hour)},
		"an end that has passed":        {ID: "x", Stance: wire.StanceConnect, Until: time.Now().Add(-time.Minute)},
	} {
		if why := g.r.startStance(ctx, set); why == "" {
			t.Errorf("%s was started", name)
		}
	}
}

// Losing belfry past the offline limit reverts the stance.
func TestAStanceRevertsWhenBelfryIsGone(t *testing.T) {
	g := newStanceRig(t)
	g.r.OfflineLimit = 40 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go g.r.watchOffline(ctx)

	g.r.startStance(ctx, connectFor("s1", time.Hour))
	<-g.fake.runs
	if b := g.said(t, "stance.reverted"); b["why"] != "offline" {
		t.Errorf("after losing belfry = %v", b)
	}
}

// A stance running when the sentinel stopped is reported ended after the
// restart.
func TestAStanceRunningAtARestartIsReverted(t *testing.T) {
	for _, c := range []struct {
		until time.Duration
		why   string
	}{{time.Hour, "restarted"}, {-time.Minute, "timer"}} {
		g := newStanceRig(t)
		b, _ := json.Marshal(wire.CurrentStance{ID: "s1", Stance: wire.StanceConnect, Until: time.Now().Add(c.until)})
		if err := os.WriteFile(filepath.Join(g.r.Dir, stanceFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		g.r.revertLeftover()
		if body := g.said(t, "stance.reverted"); body["id"] != "s1" || body["why"] != c.why {
			t.Errorf("until %v: %v; want %s", c.until, body, c.why)
		}
		if _, err := os.Stat(filepath.Join(g.r.Dir, stanceFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the file is still there: %v", err)
		}
	}
}

// A connect given up because belfry was unreachable over it is reported
// reverted, as unreachable; path: all's offline limit is 2 minutes.
func TestAnUnreachableConnectIsReverted(t *testing.T) {
	g := newStanceRig(t)
	g.r.startStance(t.Context(), connectFor("s1", time.Hour))
	<-g.fake.runs
	g.fake.err = errUnreachable
	close(g.fake.finish)
	if b := g.said(t, "stance.reverted"); b["why"] != "unreachable" {
		t.Errorf("stance.reverted = %v", b)
	}

	all := connectFor("s2", time.Hour)
	all.Params = []byte(`{"via":"wifi","network":"a-hall","path":"all"}`)
	if stanceLimit(all) != allOfflineLimit || stanceLimit(connectFor("s3", time.Hour)) != 0 {
		t.Errorf("limits = %v, %v", stanceLimit(all), stanceLimit(connectFor("s3", time.Hour)))
	}
}
