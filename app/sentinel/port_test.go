package sentinel

import (
	"context"
	"encoding/json/v2"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/portlisten"
)

// fakePorts is a listener the test speaks through: each interface's
// heard function, once its listener is running.
type fakePorts struct {
	mu    sync.Mutex
	heard map[string]func(portlisten.Frame)
	fail  map[string]error
}

func (f *fakePorts) listen(ctx context.Context, iface string, heard func(portlisten.Frame)) error {
	f.mu.Lock()
	if err := f.fail[iface]; err != nil {
		f.mu.Unlock()
		return err
	}
	f.heard[iface] = heard
	f.mu.Unlock()
	<-ctx.Done()
	f.mu.Lock()
	delete(f.heard, iface)
	f.mu.Unlock()
	return nil
}

// say hands frames to iface's listener, waiting for it to start.
func (f *fakePorts) say(t *testing.T, iface string, frames ...portlisten.Frame) {
	t.Helper()
	for range 200 {
		f.mu.Lock()
		h := f.heard[iface]
		f.mu.Unlock()
		if h != nil {
			for _, fr := range frames {
				h(fr)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no listener on %s", iface)
}

// collected is what a PortWatch emitted.
type collected struct {
	mu    sync.Mutex
	items []wire.Item
}

func (c *collected) emit(it wire.Item) {
	c.mu.Lock()
	c.items = append(c.items, it)
	c.mu.Unlock()
}

func (c *collected) take() []wire.Item {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.items
	c.items = nil
	return out
}

func types(items []wire.Item) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.Kind+":"+it.Type+"@"+it.Iface)
	}
	return out
}

func TestPortWatch(t *testing.T) {
	fake := &fakePorts{heard: map[string]func(portlisten.Frame){}, fail: map[string]error{}}
	clock := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	list := []ifaces.Info{
		{Name: "eth0", Up: true, Carrier: true},
		{Name: "eth1", Up: true},                             // no cable
		{Name: "eth0.20", Up: true, Carrier: true, VLAN: 20}, // a VLAN of eth0's
		{Name: "wlan0", Up: true, Carrier: true, Wireless: true},
		{Name: "docker0", Up: true, Carrier: true},
	}
	var mu sync.Mutex
	w := &PortWatch{
		Log:    slog.New(slog.DiscardHandler),
		Ifaces: func() ([]ifaces.Info, error) { return list, nil },
		Listen: fake.listen,
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return clock },
		ports:  map[string]*port{}, said: map[string]string{},
	}
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }

	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	var got collected

	w.relist(ctx, &wg, got.emit)
	if n := len(w.ports); n != 1 || w.ports["eth0"] == nil {
		t.Fatalf("listening on %v, want only eth0", w.ports)
	}

	gw, rogue := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.9")
	bpdu := portlisten.Frame{From: "02:00:5e:00:53:01", BPDU: &portlisten.BPDU{Proto: "rstp", Root: "1000.02005e005301", Bridge: "8000.02005e005301"}}
	tc := bpdu
	tc.BPDU = &portlisten.BPDU{Proto: "rstp", Root: "1000.02005e005301", Bridge: "8000.02005e005301", TC: true}
	neighbour := portlisten.Frame{From: "02:00:5e:00:53:01", LLDP: &portlisten.LLDP{Chassis: "02:00:5e:00:53:01", Port: "gi1/0/7", Name: "a-switch", TTL: 120}}
	offer := func(server netip.Addr) portlisten.Frame {
		return portlisten.Frame{From: "02:00:5e:00:53:02", DHCP: &portlisten.DHCP{Type: "offer", Server: server, Offered: netip.MustParseAddr("192.0.2.50"), Router: gw}}
	}

	// The first of each says so; the rest of the same are only counted.
	fake.say(t, "eth0", bpdu, bpdu, tc, tc, neighbour, neighbour, offer(gw), offer(gw), offer(rogue), offer(rogue))
	evs := got.take()
	want := []string{"event:port.bpdu_seen@eth0", "event:port.topology_change@eth0", "event:port.lldp_changed@eth0", "event:port.second_dhcp@eth0"}
	if g := types(evs); !slices.Equal(g, want) {
		t.Fatalf("events %v, want %v", g, want)
	}
	var second map[string]string
	if err := json.Unmarshal(evs[3].Body, &second); err != nil || second["server"] != "192.0.2.9" || second["first"] != "192.0.2.1" {
		t.Errorf("second_dhcp says %v (%v)", second, err)
	}

	// The minute's item.
	w.summarise(got.emit)
	items := got.take()
	if len(items) != 1 || items[0].Kind != wire.KindPort.String() || items[0].Iface != "eth0" {
		t.Fatalf("summary %v", types(items))
	}
	var h wire.PortHeard
	if err := json.Unmarshal(items[0].State, &h); err != nil {
		t.Fatal(err)
	}
	if h.BPDUs != 4 || h.TCs != 2 || h.Root != "1000.02005e005301" || h.Proto != "rstp" ||
		h.LLDP == nil || h.LLDP.Name != "a-switch" || len(h.DHCP) != 2 || h.DHCP[0].N != 2 || h.DHCP[1].Server != "192.0.2.9" {
		t.Errorf("heard %+v", h)
	}

	// A quiet minute is still sent, and says nothing but the neighbour,
	// whose announcement still holds.
	w.summarise(got.emit)
	items = got.take()
	h = wire.PortHeard{}
	if err := json.Unmarshal(items[0].State, &h); err != nil {
		t.Fatal(err)
	}
	if h.BPDUs != 0 || h.DHCP != nil || h.LLDP == nil {
		t.Errorf("a quiet minute heard %+v", h)
	}

	// BPDUs back after ten quiet minutes are news again, and a neighbour
	// whose announcement ran out is gone.
	advance(11 * time.Minute)
	fake.say(t, "eth0", bpdu)
	w.summarise(got.emit)
	if g := types(got.take()); !slices.Equal(g, []string{"event:port.bpdu_seen@eth0", "event:port.lldp_changed@eth0", "port:@eth0"}) {
		t.Errorf("after a quiet spell: %v", g)
	}

	// A port whose listener can't run sends nothing, and is tried again.
	fake.mu.Lock()
	fake.fail["eth1"] = portlisten.ErrUnsupported
	fake.mu.Unlock()
	list[1].Carrier = true
	w.relist(ctx, &wg, got.emit)
	for range 200 {
		w.mu.Lock()
		failed := w.ports["eth1"] != nil && w.ports["eth1"].failed
		w.mu.Unlock()
		if failed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	w.summarise(got.emit)
	if g := types(got.take()); !slices.Equal(g, []string{"port:@eth0"}) {
		t.Errorf("with eth1 failing: %v", g)
	}

	// The cable out: eth0 is no longer heard.
	list[0].Carrier = false
	w.relist(ctx, &wg, got.emit)
	w.summarise(got.emit)
	for _, it := range got.take() {
		if it.Iface == "eth0" {
			t.Errorf("eth0 reported with its cable out: %v", it)
		}
	}
}
