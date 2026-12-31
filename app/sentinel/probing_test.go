package sentinel

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/netinfo"
)

// The list of what is failing is held back until every target has been
// judged: before that, one that was failing before a restart would look
// recovered, and its alert would clear.
func TestWhatIsFailingWaitsUntilItIsKnown(t *testing.T) {
	broken := errors.New("timeout")
	var own []string
	p := quietProber()
	p.Resolvers = func() ([]string, error) { return own, nil }
	p.DNS = func(context.Context, string, string) (time.Duration, error) { return 0, broken }
	p.defaults()
	b := &Probing{}
	var c collector
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	unknown := func(when string) {
		t.Helper()
		if got := b.Failing(now); got != nil {
			t.Errorf("%s = %+v; want it unsaid", when, got)
		}
	}

	unknown("with no prober")
	b.join(p)
	unknown("before the first round")
	p.succeeded(c.emit, "gw", gatewayTarget)
	for range failAfter {
		unknown("before the DNS server failed three times")
		p.round(t.Context(), c.emit, "wlan1")
	}
	unknown("before the link's own DNS servers were read")

	own = []string{"198.51.100.53:53"}
	for range failAfter {
		unknown("before the link's own DNS server was judged")
		p.round(t.Context(), c.emit, "wlan1")
	}
	got := b.Failing(now)
	if len(got) != 2 {
		t.Fatalf("failing = %+v; want both DNS servers", got)
	}
	for _, f := range got {
		if f.Probe != "dns" || f.Iface != "wlan1" || f.Since.After(now) || now.Sub(f.Since) > time.Minute {
			t.Errorf("failing = %+v; want dns on wlan1, since just now", f)
		}
	}

	// The link goes down and names no servers: they are still failing.
	own = nil
	p.round(t.Context(), c.emit, "wlan1")
	if got := b.Failing(now); len(got) != 2 {
		t.Errorf("with the link down, failing = %+v; want both still", got)
	}

	p.succeeded(c.emit, "dns", "192.0.2.53")
	p.succeeded(c.emit, "dns", "198.51.100.53")
	if got := b.Failing(now); got == nil || len(got) != 0 {
		t.Errorf("once they answered = %+v; want an empty list", got)
	}

	// A second prober that can't say yet holds the whole list back, and
	// no longer once it leaves.
	other := quietProber()
	other.defaults()
	b.join(other)
	unknown("with a stance's prober just started")
	b.leave(other)
	if b.Failing(now) == nil {
		t.Error("unsaid after the stance's prober left")
	}
}

// Where the gateway or the link's DNS servers can never be read, the list
// is about the rest.
func TestWhatCantBeProbedHereIsntWaitedFor(t *testing.T) {
	p := quietProber()
	p.Route = func() (netinfo.Route, error) { return netinfo.Route{}, errors.ErrUnsupported }
	p.Resolvers = func() ([]string, error) { return nil, errors.ErrUnsupported }
	p.FirstRound = true
	p.Probing = &Probing{}

	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx, c.emit) }()
	waitFor(t, "the list", func() bool { return p.Probing.Failing(time.Now()) != nil })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A stance's prober says at its end what it leaves failing. The passive
// one doesn't: it ends with the sentinel, which probes the same targets
// when it is back, and saying so would clear alerts that are still true.
func TestOnlyAStancesProbesStopWhatWasFailing(t *testing.T) {
	for _, stance := range []bool{true, false} {
		p := quietProber()
		p.Log = slog.New(slog.DiscardHandler)
		p.GatewayEvery = time.Millisecond
		p.Ping = func(context.Context, netip.Addr) (time.Duration, error) { return 0, errors.New("timeout") }
		p.ForStance, p.Probing = stance, &Probing{}

		var c collector
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- p.Run(ctx, c.emit) }()
		waitFor(t, "the gateway to be reported failing", func() bool { return len(c.find("event", "probe.failing", "gateway")) == 1 })
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		got := c.find(wire.KindEvent.String(), "probe.stopped", "gateway")
		switch {
		case stance && (len(got) != 1 || got[0].Iface != "wlan1"):
			t.Errorf("a stance's probes ended with %+v; want the gateway stopped once, on wlan1", got)
		case !stance && len(got) != 0:
			t.Errorf("the passive probes ended with %+v; want nothing", got)
		}
		if left := len(p.Probing.probers); left != 0 && stance {
			t.Error("the stance's prober is still listed")
		}
	}
}
