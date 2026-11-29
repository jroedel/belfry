package sentinel

import (
	"context"
	"crypto/ed25519"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// The commands loop long-polls; a long poll cut short (a proxy's timeout,
// say) is followed by a plain request after a pause, and the long poll
// resumes with half the wait.
func TestCommandsAreLongPolledAndACutPollWaitsLess(t *testing.T) {
	defer func(gap, back, cut time.Duration) { minGap, firstBackoff, cutAfter = gap, back, cut }(minGap, firstBackoff, cutAfter)
	minGap, firstBackoff, cutAfter = time.Millisecond, 5*time.Millisecond, 20*time.Millisecond

	var (
		mu    sync.Mutex
		waits []int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wire.PathCommands {
			http.NotFound(w, r)
			return
		}
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		mu.Lock()
		waits = append(waits, wait)
		n := len(waits)
		mu.Unlock()

		switch {
		case n == 1:
			// The first long poll is cut short by something in between.
			time.Sleep(30 * time.Millisecond)
			w.WriteHeader(http.StatusBadGateway)
		case wait > 0:
			time.Sleep(5 * time.Millisecond) // a long poll held, then answered empty
			w.Write([]byte(`{"commands": []}`))
		default:
			w.Write([]byte(`{"commands": []}`))
		}
	}))
	t.Cleanup(srv.Close)

	_, sign, _ := ed25519.GenerateKey(nil)
	base, _ := url.Parse(srv.URL)
	r := &Runner{
		Log:           slog.New(slog.DiscardHandler),
		Client:        NewClient(base, Identity{Sentinel: "s", SignKey: sign}),
		CommandsWait:  wire.MaxWait,
		CommandsEvery: time.Second,
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.obey(ctx, make(chan struct{}, 1)); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := append([]int(nil), waits...)
		mu.Unlock()
		if len(got) >= 4 {
			cancel()
			<-done
			if got[0] != wire.MaxWait || got[1] != 0 || got[2] != wire.MaxWait/2 || got[3] != wire.MaxWait/2 {
				t.Errorf("waits asked for = %v; want %d, then 0 after the cut, then %d", got, wire.MaxWait, wire.MaxWait/2)
			}
			return
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("after 5 s, the waits asked for = %v", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Capabilities ride in the next batch, and stop once belfry has them.
func TestCapabilitiesAreSentUntilBelfryHasThem(t *testing.T) {
	r := &Runner{}
	if c := r.unsentCapabilities(); c != nil {
		t.Fatalf("before any are known: %v", c)
	}
	caps := []wire.Capability{{Iface: "wlan0", Wireless: true, Bands: []string{"2.4", "5"}}}
	r.SetCapabilities(caps)
	sent := r.unsentCapabilities()
	if len(sent) != 1 {
		t.Fatalf("unsent = %v", sent)
	}

	// They changed while the batch was on its way: still unsent.
	r.SetCapabilities([]wire.Capability{{Iface: "eth0", VLAN: true}, caps[0]})
	r.capabilitiesSent(sent)
	if c := r.unsentCapabilities(); len(c) != 2 {
		t.Fatalf("after a change on the way = %v", c)
	}
	r.capabilitiesSent(r.unsentCapabilities())
	if c := r.unsentCapabilities(); c != nil {
		t.Errorf("after belfry had them = %v", c)
	}
}
