package sentinel

import (
	"context"
	"crypto/ecdh"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/dhcp4"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netconf"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/seal"
	"github.com/jroedel/belfry/foundation/wpactl"
)

// fakeRadio is a wpa_supplicant that hears what the test sends it.
type fakeRadio struct {
	joined chan wpactl.Network
	events chan wpactl.Event
	mu     sync.Mutex
	left   bool
	closed bool
}

func (f *fakeRadio) Join(ctx context.Context, n wpactl.Network) error {
	f.joined <- n
	return nil
}
func (f *fakeRadio) Next(ctx context.Context) (wpactl.Event, error) {
	select {
	case <-ctx.Done():
		return wpactl.Event{}, ctx.Err()
	case ev := <-f.events:
		return ev, nil
	}
}
func (f *fakeRadio) Leave(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.left = true
	return nil
}
func (f *fakeRadio) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// probesSource reports one observation and waits for its end.
type probesSource struct{ stopped chan struct{} }

func (probesSource) Name() string { return "probes" }
func (p probesSource) Run(ctx context.Context, emit func(wire.Item)) error {
	emit(wire.Item{Kind: wire.KindObservation.String(), Metric: "probe.gw.ms", Stance: "passive", N: 1})
	<-ctx.Done()
	close(p.stopped)
	return nil
}

type connectRig struct {
	c       *ConnectStance
	radio   *fakeRadio
	key     *ecdh.PrivateKey
	applied []string
	metric  atomic.Uint32
	undone  atomic.Int32
	release atomic.Int32
	stopped chan struct{}
	items   chan wire.Item
}

func newConnectRig(t *testing.T) *connectRig {
	t.Helper()
	key, _ := ecdh.X25519().GenerateKey(nil)
	g := &connectRig{
		radio:   &fakeRadio{joined: make(chan wpactl.Network, 1), events: make(chan wpactl.Event)},
		key:     key,
		stopped: make(chan struct{}),
		items:   make(chan wire.Item, 64),
	}
	g.c = &ConnectStance{
		Log: slog.New(slog.DiscardHandler), SealKey: key,
		Ifaces: func() ([]ifaces.Info, error) {
			return []ifaces.Info{{Name: "eth0"}, {Name: "wlan0", Wireless: true}}, nil
		},
		Route: func() (netinfo.Route, error) { return netinfo.Route{Iface: "eth0"}, nil },
		Radio: func(ctx context.Context, iface string) (Radio, error) { return g.radio, nil },
		Lease: func(ctx context.Context, iface string) (dhcp4.Lease, error) {
			return dhcp4.Lease{Addr: netip.MustParsePrefix("192.0.2.41/24"), Router: netip.MustParseAddr("192.0.2.1")}, nil
		},
		Release: func(string, dhcp4.Lease) error { g.release.Add(1); return nil },
		Apply: func(iface string, addr netip.Prefix, gw netip.Addr, metric uint32) (func() error, error) {
			g.applied = append(g.applied, iface, addr.String(), gw.String())
			g.metric.Store(metric)
			return func() error { g.undone.Add(1); return nil }, nil
		},
		Ping:   func(ctx context.Context, addr netip.Addr) (time.Duration, error) { return time.Millisecond, nil },
		Probes: func(string, dhcp4.Lease) Source { return probesSource{stopped: g.stopped} },
	}
	return g
}

func (g *connectRig) set(t *testing.T, params string, password string) wire.StanceSet {
	t.Helper()
	set := wire.StanceSet{ID: "s1", Stance: wire.StanceConnect, Params: []byte(params), Until: time.Now().Add(time.Hour)}
	if password != "" {
		sealed, err := seal.To(g.key.PublicKey().Bytes(), []byte(password))
		if err != nil {
			t.Fatal(err)
		}
		set.Sealed = sealed
	}
	return set
}

// next is the next item of typ, with its body.
func (g *connectRig) next(t *testing.T, typ string) (wire.Item, map[string]any) {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case it := <-g.items:
			if it.Type != typ && !(typ == "observation" && it.Kind == "observation") {
				continue
			}
			var body map[string]any
			if len(it.Body) > 0 {
				json.Unmarshal(it.Body, &body)
			}
			return it, body
		case <-timeout:
			t.Fatalf("no %s within 2 s", typ)
			return wire.Item{}, nil
		}
	}
}

// A connect joins the network it was given, reports each phase of the
// join, runs the probes over the radio alone, and leaves when it ends.
func TestAConnectJoinsReportsAndLeaves(t *testing.T) {
	g := newConnectRig(t)
	set := g.set(t, `{"via":"wifi","network":"a-hall","security":"wpa3-sae","fast_roaming":false,"pmf":"required","band":"5","path":"test"}`, "correct horse")

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- g.c.Run(ctx, set, func(it wire.Item) { g.items <- it }) }()

	n := <-g.radio.joined
	if n.SSID != "a-hall" || n.Password != "correct horse" || !slices.Equal(n.KeyMgmt, []string{"SAE"}) || n.PMF != 2 ||
		!slices.Contains(n.Freqs, 5180) || slices.Contains(n.Freqs, 2412) {
		t.Errorf("joined %+v", n)
	}

	const ap = "00:00:5e:00:53:1a"
	at := time.Now()
	for i, k := range []wpactl.Kind{wpactl.Authenticating, wpactl.Associating, wpactl.Associated, wpactl.Connected} {
		g.radio.events <- wpactl.Event{Kind: k, BSSID: ap, FreqMHz: 5180, At: at.Add(time.Duration(i) * 10 * time.Millisecond)}
	}

	it, body := g.next(t, "join.attempt")
	if it.Iface != "wlan0" || body["network"] != "a-hall" || body["bssid"] != ap || body["band"] != "5" {
		t.Errorf("join.attempt = %+v %v", it, body)
	}
	for _, phase := range []string{"auth", "assoc", "handshake", "dhcp", "first_traffic"} {
		if _, b := g.next(t, "join.phase"); b["phase"] != phase {
			t.Errorf("phase = %v; want %s", b, phase)
		}
	}
	if obs, _ := g.next(t, "observation"); obs.Stance != "connect" {
		t.Errorf("an observation over the connection has stance %q", obs.Stance)
	}
	if !slices.Equal(g.applied, []string{"wlan0", "192.0.2.41/24", "192.0.2.1"}) || g.metric.Load() != netconf.TestMetric {
		t.Errorf("applied %v at metric %d; want path test's metric, which never wins", g.applied, g.metric.Load())
	}

	// Dropped by the access point: reported, the address taken off.
	g.radio.events <- wpactl.Event{Kind: wpactl.Disconnected, BSSID: ap, Reason: "3"}
	if _, b := g.next(t, "join.disconnected"); b["reason"] != "3" || b["phase"] != "post_handshake" || b["locally_generated"] != false {
		t.Errorf("join.disconnected = %v", b)
	}
	<-g.stopped
	for deadline := time.Now().Add(2 * time.Second); g.undone.Load() != 1 || g.release.Load() != 1; {
		if time.Now().After(deadline) {
			t.Fatalf("after the disconnect: undone %d, released %d", g.undone.Load(), g.release.Load())
		}
		time.Sleep(time.Millisecond)
	}

	// A wrong password, on the next try.
	g.radio.events <- wpactl.Event{Kind: wpactl.Associating, BSSID: ap, FreqMHz: 5180}
	g.radio.events <- wpactl.Event{Kind: wpactl.TempDisabled, Reason: "WRONG_KEY"}
	if _, b := g.next(t, "join.failed"); b["phase"] != "handshake" || b["reason"] != "WRONG_KEY" {
		t.Errorf("join.failed = %v", b)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	if !g.radio.left || !g.radio.closed {
		t.Error("the network wasn't left, or the radio closed")
	}
}

// What can't be joined is refused before the stance is accepted.
func TestAConnectRefusesWhatItCantDo(t *testing.T) {
	g := newConnectRig(t)
	for name, c := range map[string]struct{ params, password string }{
		"wired":               {`{"via":"wired","network":"a-hall","path":"test"}`, ""},
		"path all, unwatched": {`{"via":"wifi","network":"a-hall","path":"all"}`, ""},
		"no network":          {`{"via":"wifi","network":"","path":"test"}`, ""},
		"enterprise":          {`{"via":"wifi","network":"a-hall","security":"wpa2-enterprise","path":"test"}`, ""},
		"a missing password":  {`{"via":"wifi","network":"a-hall","security":"wpa2-psk","path":"test"}`, ""},
		"a radio that isn't":  {`{"via":"wifi","iface":"eth0","network":"a-hall","path":"test"}`, ""},
		"parameters not JSON": {`{`, ""},
	} {
		if err := g.c.Check(g.set(t, c.params, c.password)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	// The only radio carries the route to belfry.
	g.c.Route = func() (netinfo.Route, error) { return netinfo.Route{Iface: "wlan0"}, nil }
	if err := g.c.Check(g.set(t, `{"via":"wifi","network":"a-hall","path":"test"}`, "")); err == nil {
		t.Error("a connect on the radio belfry is reached over was accepted")
	}

	// A password sealed to another sentinel doesn't open.
	g.c.Route = func() (netinfo.Route, error) { return netinfo.Route{Iface: "eth0"}, nil }
	other, _ := ecdh.X25519().GenerateKey(nil)
	sealed, _ := seal.To(other.PublicKey().Bytes(), []byte("correct horse"))
	set := g.set(t, `{"via":"wifi","network":"a-hall","security":"wpa2-psk","path":"test"}`, "")
	set.Sealed = sealed
	if err := g.c.Run(t.Context(), set, func(wire.Item) {}); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("a password for another sentinel = %v", err)
	}
}

func TestTheNetworkFollowsTheParameters(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		security, password string
		ft                 *bool
		want               []string
	}{
		{"wpa2-psk", "pw", nil, []string{"FT-PSK", "WPA-PSK"}},
		{"wpa2-psk", "pw", &yes, []string{"FT-PSK"}},
		{"wpa2-psk", "pw", &no, []string{"WPA-PSK"}},
		{"wpa3-transition", "pw", &no, []string{"SAE", "WPA-PSK"}},
		{"open", "", &yes, []string{"NONE"}},
		{"", "pw", &no, []string{"SAE", "WPA-PSK"}},
		{"", "", nil, []string{"NONE"}},
	} {
		p := connectParams{Network: "a-hall", Security: c.security, FT: c.ft}
		if got := network(p, c.password).KeyMgmt; !slices.Equal(got, c.want) {
			t.Errorf("%q, ft %v: key_mgmt %v; want %v", c.security, c.ft, got, c.want)
		}
	}
	if n := network(connectParams{PMF: "off", MAC: "random"}, ""); n.PMF != 0 || !n.RandomMAC {
		t.Errorf("pmf off, random MAC = %+v", n)
	}
}

// joinedOver runs a path: all connect on g until it has joined, and
// returns Run's end.
func (g *connectRig) joinedOver(t *testing.T, ctx context.Context) <-chan error {
	t.Helper()
	set := g.set(t, `{"via":"wifi","network":"a-hall","security":"open","path":"all"}`, "")
	if err := g.c.Check(set); err != nil {
		t.Fatalf("path all refused: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- g.c.Run(ctx, set, func(it wire.Item) { g.items <- it }) }()
	<-g.radio.joined
	for _, k := range []wpactl.Kind{wpactl.Authenticating, wpactl.Associating, wpactl.Associated, wpactl.Connected} {
		g.radio.events <- wpactl.Event{Kind: k, BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180}
	}
	g.next(t, "observation")
	return done
}

// With path: all, the new connection's route wins, connections made the
// old way are dropped, and the stance runs on while belfry answers over
// it.
func TestAPathAllConnectMovesEverything(t *testing.T) {
	g := newConnectRig(t)
	var moved atomic.Int32
	g.c.Reached, g.c.Moved, g.c.Unreachable = time.Now, func() { moved.Add(1) }, 30*time.Millisecond

	ctx, cancel := context.WithCancel(t.Context())
	done := g.joinedOver(t, ctx)
	if g.metric.Load() != netconf.AllMetric || moved.Load() != 1 {
		t.Errorf("metric %d, moved %d times; want everything over the new connection", g.metric.Load(), moved.Load())
	}
	select {
	case err := <-done:
		t.Fatalf("Run ended while belfry answered: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
}

// With path: all, a connection over which belfry isn't reached is given
// up: the stance ends as unreachable, and the route comes off.
func TestAPathAllConnectGivesUpWhenBelfryIsUnreachable(t *testing.T) {
	g := newConnectRig(t)
	g.c.Reached, g.c.Unreachable = func() time.Time { return time.Time{} }, 30*time.Millisecond

	done := g.joinedOver(t, t.Context())
	select {
	case err := <-done:
		if !errors.Is(err, errUnreachable) {
			t.Errorf("Run = %v; want unreachable", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("still connected after belfry was unreachable")
	}
	if g.undone.Load() != 1 || !g.radio.left {
		t.Errorf("undone %d, left %v; want the route off and the network left", g.undone.Load(), g.radio.left)
	}
}

// A connect via vlan makes the VLAN's subinterface on the trunk, asks DHCP
// until it gets an address, runs the probes over the subinterface alone,
// and takes it all down when it ends. No wpa_supplicant is involved.
func TestAConnectToAVLAN(t *testing.T) {
	g := newConnectRig(t)
	vlanRetry = 5 * time.Millisecond
	t.Cleanup(func() { vlanRetry = 30 * time.Second })
	var made, deleted atomic.Int32
	g.c.AddVLAN = func(parent string, id int) (string, func() error, error) {
		if parent != "eth0" || id != 20 {
			t.Errorf("AddVLAN(%s, %d)", parent, id)
		}
		made.Add(1)
		return "eth0.20", func() error { deleted.Add(1); return nil }, nil
	}
	lease := g.c.Lease
	var asked atomic.Int32
	g.c.Lease = func(ctx context.Context, iface string) (dhcp4.Lease, error) {
		if asked.Add(1) == 1 {
			return dhcp4.Lease{}, errors.New("no offer")
		}
		return lease(ctx, iface)
	}
	g.c.Radio = func(context.Context, string) (Radio, error) {
		t.Error("a VLAN connect opened a wpa_supplicant")
		return nil, errors.New("no")
	}

	for _, bad := range []string{`{"via":"vlan","iface":"wlan0","vlan":20,"path":"test"}`, `{"via":"vlan","iface":"eth0","vlan":0,"path":"test"}`, `{"via":"vlan","iface":"eth9","vlan":20,"path":"test"}`} {
		if err := g.c.Check(g.set(t, bad, "")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- g.c.Run(ctx, g.set(t, `{"via":"vlan","iface":"eth0","vlan":20,"path":"test"}`, ""), func(it wire.Item) { g.items <- it })
	}()

	if it, b := g.next(t, "join.failed"); it.Iface != "eth0.20" || b["phase"] != "dhcp" || b["reason"] != "no offer" {
		t.Errorf("the first try = %+v %v", it, b)
	}
	for _, phase := range []string{"dhcp", "first_traffic"} {
		if _, b := g.next(t, "join.phase"); b["phase"] != phase {
			t.Errorf("phase = %v; want %s", b, phase)
		}
	}
	if obs, _ := g.next(t, "observation"); obs.Stance != "connect" {
		t.Errorf("an observation over the VLAN has stance %q", obs.Stance)
	}
	if !slices.Equal(g.applied, []string{"eth0.20", "192.0.2.41/24", "192.0.2.1"}) {
		t.Errorf("applied %v", g.applied)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	<-g.stopped
	if made.Load() != 1 || deleted.Load() != 1 || g.undone.Load() != 1 || g.release.Load() != 1 {
		t.Errorf("made %d, deleted %d, undone %d, released %d", made.Load(), deleted.Load(), g.undone.Load(), g.release.Load())
	}
}
