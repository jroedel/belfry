package sentinel

import (
	"context"
	"encoding/json/v2"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/netprobe"
	"github.com/jroedel/belfry/foundation/wifi"
)

// quietProber is a prober whose own cadences never come round in a test,
// so whatever it reports was asked for.
func quietProber() *Prober {
	return &Prober{
		Log: slog.New(slog.DiscardHandler),
		Settings: func() wire.Settings {
			return wire.Settings{Probes: wire.Probes{DNSName: "example.org", DNS: []string{"192.0.2.53"}, HTTP: []string{"http://example.org/204"}}}
		},
		Route: func() (netinfo.Route, error) {
			return netinfo.Route{Gateway: netip.MustParseAddr("192.0.2.1"), Iface: "wlan1"}, nil
		},
		Resolvers: func() ([]string, error) { return nil, nil },
		Ping:      func(context.Context, netip.Addr) (time.Duration, error) { return time.Millisecond, nil },
		DNS:       func(context.Context, string, string) (time.Duration, error) { return 9 * time.Millisecond, nil },
		HTTP: func(context.Context, string) (netprobe.HTTPResult, error) {
			return netprobe.HTTPResult{Status: 204, Took: 30 * time.Millisecond}, nil
		},
		GatewayEvery: time.Hour, Every: time.Hour, ClockEvery: time.Hour,
	}
}

// heardEvent runs ring, if any, until c holds an event of typ, and returns
// its body. A bell rung before its listener is waiting is missed, as it
// should be, so ringing again until heard is how a test meets the
// listener.
func heardEvent(t *testing.T, c *collector, typ string, ring func()) map[string]any {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ring != nil {
			ring()
		}
		if got := c.find(wire.KindEvent.String(), typ, ""); len(got) > 0 {
			var body map[string]any
			if err := json.Unmarshal(got[0].Body, &body); err != nil {
				t.Fatal(err)
			}
			return body
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no %s within 2 s", typ)
	return nil
}

// check.now's bell runs a round at once: the gateway, every target, and a
// check.ran that says it is over.
func TestAnAskedRoundRunsAtOnce(t *testing.T) {
	p := quietProber()
	p.Asked = &Bell{}
	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go p.Run(ctx, c.emit)

	if body := heardEvent(t, &c, "check.ran", p.Asked.Ring); body["why"] != "asked" {
		t.Errorf("check.ran = %v", body)
	}
	for _, m := range []struct{ metric, target string }{
		{"probe.gw.ms", gatewayTarget}, {"probe.dns.ms", "192.0.2.53"}, {"probe.http.ms", "http://example.org/204"},
	} {
		if got := c.find(wire.KindObservation.String(), m.metric, m.target); len(got) == 0 {
			t.Errorf("no %s for %s after the asked round", m.metric, m.target)
		}
	}
	if ran := c.find(wire.KindEvent.String(), "check.ran", ""); len(ran) == 0 || ran[0].Iface != "wlan1" {
		t.Errorf("check.ran = %+v; want it on the route's interface", ran)
	}
}

// A connect stance's prober runs its first round as soon as it starts,
// unasked.
func TestAFirstRoundRunsAtOnce(t *testing.T) {
	p := quietProber()
	p.FirstRound = true
	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go p.Run(ctx, c.emit)

	if body := heardEvent(t, &c, "check.ran", nil); body["why"] != "first" {
		t.Errorf("check.ran = %v", body)
	}
	if got := c.find(wire.KindObservation.String(), "probe.dns.ms", "192.0.2.53"); len(got) == 0 {
		t.Error("no DNS probe in the first round")
	}
}

// scan.now's bell scans anew, even when what the kernel kept is fresh,
// and says so with scan.ran.
func TestAnAskedScanScansAnew(t *testing.T) {
	w, radio := scanRig(
		[]wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -61, time.Second)},
		[]wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -58, 0)},
	)
	w.First, w.Asked = time.Hour, &Bell{}
	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx, c.emit)
	}()

	body := heardEvent(t, &c, "scan.ran", w.Asked.Ring)
	cancel()
	<-done
	if body["radios"] != 1.0 || radio.scans == 0 {
		t.Errorf("scan.ran = %v after %d scans; want one radio, scanned anew", body, radio.scans)
	}
	if got := c.find(wire.KindScan.String(), "", ""); len(got) == 0 {
		t.Error("no scan item")
	}
}

// Where nothing can be scanned, scan.now still hears back: no radios.
func TestAnAskedScanWithoutWiFiStillAnswers(t *testing.T) {
	w := &ScanWatch{Log: slog.New(slog.DiscardHandler), Asked: &Bell{}}
	var c collector
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go w.Run(ctx, c.emit)

	if body := heardEvent(t, &c, "scan.ran", w.Asked.Ring); body["radios"] != 0.0 {
		t.Errorf("scan.ran = %v", body)
	}
}

// check.now and scan.now ring their bell and answer done; a sentinel
// without one refuses.
func TestCheckAndScanNowRingTheirBell(t *testing.T) {
	r := &Runner{Log: slog.New(slog.DiscardHandler), Version: "v0.0.0-test", CheckNow: &Bell{}}
	rung := r.CheckNow.Rung()

	ack, ok := r.do(t.Context(), wire.Command{ID: "check-1", Kind: wire.CommandCheckNow}, nil)
	if !ok || ack.Outcome != wire.OutcomeDone {
		t.Errorf("check.now = %+v", ack)
	}
	select {
	case <-rung:
	default:
		t.Error("check.now didn't ring")
	}

	ack, ok = r.do(t.Context(), wire.Command{ID: "scan-1", Kind: wire.CommandScanNow}, nil)
	if !ok || ack.Outcome != wire.OutcomeRefused || ack.Reason == "" {
		t.Errorf("scan.now without a scanner = %+v; want refused, with why", ack)
	}
}
