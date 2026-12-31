package sentinel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/netprobe"
)

// collector keeps what a source emits.
type collector struct {
	mu    sync.Mutex
	items []wire.Item
}

func (c *collector) emit(it wire.Item) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = append(c.items, it)
}

func (c *collector) find(kind, name, target string) []wire.Item {
	c.mu.Lock()
	defer c.mu.Unlock()

	var out []wire.Item
	for _, it := range c.items {
		if it.Kind == kind && (it.Metric == name || it.Type == name) && it.Target == target {
			out = append(out, it)
		}
	}
	return out
}

// TestTheProbesReportEachTarget runs the prober against fakes, never a
// network: each target gets its own observations, a target that keeps
// failing is reported once as failing and once as recovered, and a portal
// is reported once.
func TestTheProbesReportEachTarget(t *testing.T) {
	var (
		mu        sync.Mutex
		dnsBroken = true
		portal    = true
	)

	settings := wire.Settings{Probes: wire.Probes{
		DNSName: "example.org",
		DNS:     []string{"192.0.2.53"},
		DoT:     []string{"dot.example.org"},
		HTTP:    []string{"http://example.org/204"},
		NTP:     []string{"time.example.org"},
	}}

	p := &Prober{
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settings: func() wire.Settings { return settings },
		Route: func() (netinfo.Route, error) {
			return netinfo.Route{Gateway: netip.MustParseAddr("192.0.2.1"), Iface: "wlan0"}, nil
		},
		Resolvers: func() ([]string, error) { return []string{"198.51.100.53:53"}, nil },
		Ping:      func(context.Context, netip.Addr) (time.Duration, error) { return 2 * time.Millisecond, nil },
		DNS: func(_ context.Context, server, _ string) (time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			if server == "192.0.2.53:53" && dnsBroken {
				return 0, netprobe.ErrAnswer
			}
			return 10 * time.Millisecond, nil
		},
		DoT: func(_ context.Context, server, serverName, _ string) (time.Duration, error) {
			if server != "dot.example.org:853" || serverName != "dot.example.org" {
				t.Errorf("DoT went to %s as %s", server, serverName)
			}
			return 30 * time.Millisecond, nil
		},
		HTTP: func(context.Context, string) (netprobe.HTTPResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if portal {
				return netprobe.HTTPResult{Took: time.Millisecond, Status: http.StatusFound, Location: "http://portal.example.org/"}, nil
			}
			return netprobe.HTTPResult{Took: 20 * time.Millisecond, Status: http.StatusNoContent}, nil
		},
		NTP: func(context.Context, string) (netprobe.NTPResult, error) {
			return netprobe.NTPResult{Offset: -40 * time.Millisecond}, nil
		},
		GatewayEvery: 5 * time.Millisecond,
		Every:        20 * time.Millisecond,
		ClockEvery:   time.Hour,
	}

	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx, c.emit) }()

	waitFor(t, "the DNS server to be reported failing", func() bool {
		return len(c.find("event", "probe.failing", "192.0.2.53")) == 1
	})
	mu.Lock()
	dnsBroken, portal = false, false
	mu.Unlock()
	waitFor(t, "the DNS server to recover and the portal to go", func() bool {
		return len(c.find("event", "probe.recovered", "192.0.2.53")) == 1 &&
			len(c.find("observation", "probe.http.ms", "http://example.org/204")) > 0
	})

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	for _, want := range []struct{ metric, target string }{
		{"probe.gw.ms", "gateway"},
		{"probe.gw.loss_pct", "gateway"},
		{"probe.dns.ms", "198.51.100.53"}, // the link's own, named without its port
		{"probe.dns.ms", "192.0.2.53"},
		{"probe.dot.ms", "dot.example.org"},
		{"clock.offset_ms", "time.example.org"},
	} {
		got := c.find("observation", want.metric, want.target)
		if len(got) == 0 {
			t.Errorf("no %s for %s", want.metric, want.target)
			continue
		}
		if got[0].Iface != "wlan0" || got[0].Stance != "passive" || got[0].N == 0 {
			t.Errorf("%s for %s = %+v", want.metric, want.target, got[0])
		}
	}

	if offset := c.find("observation", "clock.offset_ms", "time.example.org"); len(offset) > 0 && offset[0].Last != -40 {
		t.Errorf("clock.offset_ms = %v, want -40", offset[0].Last)
	}
	if n := len(c.find("event", "probe.failing", "192.0.2.53")); n != 1 {
		t.Errorf("probe.failing was reported %d times, want once", n)
	}
	if n := len(c.find("event", "probe.captive_portal", "http://example.org/204")); n != 1 {
		t.Errorf("probe.captive_portal was reported %d times, want once", n)
	}
}

// TestAMissingAbilityIsReportedNotFaked: with no ICMP and no route, the
// prober logs it and sends nothing about the gateway.
func TestAMissingAbilityIsReportedNotFaked(t *testing.T) {
	p := &Prober{
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settings:  func() wire.Settings { return wire.Settings{} },
		Route:     func() (netinfo.Route, error) { return netinfo.Route{}, errors.ErrUnsupported },
		Resolvers: func() ([]string, error) { return nil, errors.ErrUnsupported },

		GatewayEvery: 5 * time.Millisecond,
		Every:        10 * time.Millisecond,
		ClockEvery:   time.Hour,
	}

	var c collector
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := p.Run(ctx, c.emit); err != nil {
		t.Fatal(err)
	}
	if len(c.items) != 0 {
		t.Errorf("with nothing to probe, the prober sent %+v", c.items)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited 5 s for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A probe that failed with no route recovers under the failure's empty
// interface, not the one it answered on, so belfry's episode for it ends
// (#76).
func TestARecoveryNamesTheFailuresInterface(t *testing.T) {
	p := &Prober{Log: slog.New(slog.DiscardHandler)}
	p.defaults()
	var c collector
	for range failAfter {
		p.failed(c.emit, "dns", "192.0.2.53", "", errors.New("network is unreachable"))
	}
	p.succeeded(c.emit, "dns", "192.0.2.53")
	p.failed(c.emit, "dns", "192.0.2.53", "wlan0", errors.New("timeout"))
	p.succeeded(c.emit, "dns", "192.0.2.53")

	failing, recovered := c.find("event", "probe.failing", "192.0.2.53"), c.find("event", "probe.recovered", "192.0.2.53")
	if len(failing) != 1 || len(recovered) != 1 {
		t.Fatalf("%d failing and %d recovered; want one of each", len(failing), len(recovered))
	}
	if failing[0].Iface != "" || recovered[0].Iface != "" {
		t.Errorf("failing on %q, recovered on %q; want both on the failure's (none)", failing[0].Iface, recovered[0].Iface)
	}
}

// A failing target that is no longer probed is reported stopped, once, on
// the interface its failure named, and one that wasn't failing isn't (#76).
func TestAFailingTargetNoLongerProbedStops(t *testing.T) {
	targets := wire.Probes{
		DNS: []string{"192.0.2.53", "192.0.2.54"}, DoT: []string{"dot.example.org"},
		HTTP: []string{"http://example.org/204"}, NTP: []string{"time.example.org"},
	}
	var own []string
	broken := errors.New("timeout")
	p := &Prober{
		Log:       slog.New(slog.DiscardHandler),
		Settings:  func() wire.Settings { return wire.Settings{Probes: targets} },
		Resolvers: func() ([]string, error) { return own, nil },
		DNS: func(_ context.Context, server, _ string) (time.Duration, error) {
			if server == "192.0.2.54:53" {
				return time.Millisecond, nil
			}
			return 0, broken
		},
		DoT:  func(context.Context, string, string, string) (time.Duration, error) { return 0, broken },
		HTTP: func(context.Context, string) (netprobe.HTTPResult, error) { return netprobe.HTTPResult{}, broken },
		NTP:  func(context.Context, string) (netprobe.NTPResult, error) { return netprobe.NTPResult{}, broken },
	}
	p.defaults()

	var c collector
	stops := func(target string) int { return len(c.find("event", "probe.stopped", target)) }
	own = []string{"198.51.100.53:53"}
	for range failAfter {
		p.round(t.Context(), c.emit, "wlan0")
		p.clock(t.Context(), c.emit, "wlan0")
	}

	// The site's list is emptied while the link is down: any DNS server
	// may be the link's own, so only the others are known to be gone.
	targets, own = wire.Probes{}, nil
	p.round(t.Context(), c.emit, "eth0")
	for _, target := range []string{"dot.example.org", "http://example.org/204", "time.example.org"} {
		got := c.find("event", "probe.stopped", target)
		if len(got) != 1 || got[0].Iface != "wlan0" {
			t.Errorf("%s stopped = %+v; want once, on wlan0", target, got)
		}
	}
	if stops("192.0.2.53") != 0 || stops("198.51.100.53") != 0 {
		t.Error("a DNS server was reported stopped while the link's own couldn't be read")
	}

	// The link is back with its own server, which still fails.
	own = []string{"198.51.100.53:53"}
	for range 2 {
		p.round(t.Context(), c.emit, "wlan0")
	}
	if stops("192.0.2.53") != 1 || stops("192.0.2.54") != 0 || stops("198.51.100.53") != 0 {
		t.Errorf("stopped: %d, %d and %d times; want only the failing server the site removed, once",
			stops("192.0.2.53"), stops("192.0.2.54"), stops("198.51.100.53"))
	}
}

// A prober that ends says so of what was failing: nothing else would end
// those episodes.
func TestProbesThatEndStopWhatWasFailing(t *testing.T) {
	p := quietProber()
	p.GatewayEvery = time.Millisecond
	p.Ping = func(context.Context, netip.Addr) (time.Duration, error) { return 0, errors.New("timeout") }

	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx, c.emit) }()
	waitFor(t, "the gateway to be reported failing", func() bool { return len(c.find("event", "probe.failing", "gateway")) == 1 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := c.find("event", "probe.stopped", "gateway"); len(got) != 1 || got[0].Iface != "wlan1" {
		t.Errorf("stopped = %+v; want once, on wlan1", got)
	}
}
