package sentinel

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/portlisten"
)

// What the port reader waits for before saying something again. A bridge
// sends a BPDU every two seconds, and sets the topology change flag on
// them for up to half a minute: each is said once, when it starts after
// a quiet spell, not on every frame.
const (
	bpduQuiet = 10 * time.Minute
	tcQuiet   = 5 * time.Minute
)

// PortWatch is port listen (docs/04, R8): on every wired interface that
// is up, it hears what arrives without asking (spanning-tree BPDUs, LLDP,
// DHCP servers' replies and router advertisements) and sends a port item
// each minute with what it heard, and an event when something starts:
//
//   - port.bpdu_seen, the first BPDU after ten minutes without one, and
//     the first since the sentinel started;
//   - port.topology_change, a BPDU saying the topology changed, after five
//     minutes without one;
//   - port.lldp_changed, a neighbour other than the one heard last, the
//     first since the sentinel started, or the neighbour gone;
//   - port.second_dhcp, a DHCP server other than the first one this port
//     heard since the sentinel started, once for each.
//
// An interface whose listener can't run sends no port item, since a
// minute it didn't hear isn't evidence of a quiet port.
type PortWatch struct {
	Log *slog.Logger

	// Ifaces lists the interfaces; ifaces.System().List outside tests.
	Ifaces func() ([]ifaces.Info, error)
	// Listen hears one interface until its ctx ends;
	// portlisten.Listen outside tests.
	Listen func(ctx context.Context, iface string, heard func(portlisten.Frame)) error

	// Only limits the interfaces, as LinkWatch's does.
	Only []string

	// Summary is how often a port item is sent and the interfaces are
	// read again (a minute). Now is time.Now unless set.
	Summary time.Duration
	Now     func() time.Time

	mu    sync.Mutex
	ports map[string]*port
	said  map[string]string
}

// port is one interface being heard.
type port struct {
	stop   context.CancelFunc
	failed bool

	// This minute's.
	bpdus, tcs int
	proto      string
	dhcp       map[string]*wire.DHCPHeard
	ras        map[string]*wire.RouterHeard

	// Kept across minutes.
	root, bridge     string
	lastBPDU, lastTC time.Time
	lldp             *wire.LLDPNeighbour
	lldpUntil        time.Time
	firstDHCP        string
	second           map[string]bool
}

func (w *PortWatch) Name() string { return "port" }

func (w *PortWatch) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Run hears the wired interfaces until ctx ends, and returns once every
// listener has stopped.
func (w *PortWatch) Run(ctx context.Context, emit func(wire.Item)) error {
	if w.Summary <= 0 {
		w.Summary = time.Minute
	}
	w.mu.Lock()
	w.ports, w.said = map[string]*port{}, map[string]string{}
	w.mu.Unlock()

	var wg sync.WaitGroup
	defer wg.Wait()

	w.relist(ctx, &wg, emit)
	tick := time.NewTicker(w.Summary)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			w.summarise(emit)
			w.relist(ctx, &wg, emit)
		}
	}
}

// relist starts a listener on each wired interface that is up and has
// none, and stops those on interfaces gone, down or no longer wanted. One
// whose listener failed is started again.
func (w *PortWatch) relist(ctx context.Context, wg *sync.WaitGroup, emit func(wire.Item)) {
	list, err := w.Ifaces()
	if err != nil {
		w.say("ifaces", "the network interfaces can't be read here; ports aren't heard", err)
		return
	}
	want := map[string]bool{}
	for _, i := range list {
		if !i.Wireless && i.VLAN == 0 && i.Up && i.Carrier && watchable(w.Only, i.Name) {
			want[i.Name] = true
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	for name, p := range w.ports {
		if !want[name] || p.failed {
			p.stop()
			delete(w.ports, name)
		}
	}
	for name := range want {
		if w.ports[name] != nil {
			continue
		}
		lctx, stop := context.WithCancel(ctx)
		p := &port{stop: stop, dhcp: map[string]*wire.DHCPHeard{}, ras: map[string]*wire.RouterHeard{}, second: map[string]bool{}}
		w.ports[name] = p
		wg.Go(func() {
			defer stop()
			err := w.Listen(lctx, name, func(f portlisten.Frame) { w.heard(emit, name, p, f) })
			if err == nil || lctx.Err() != nil {
				return
			}
			w.mu.Lock()
			p.failed = true
			w.mu.Unlock()
			w.say(name, "the port can't be heard on "+name, err)
		})
	}
}

// say logs a problem once, and again only when it changes.
func (w *PortWatch) say(what, msg string, err error) {
	text := msg
	if err != nil {
		text += ": " + err.Error()
	}
	w.mu.Lock()
	same := w.said[what] == text
	w.said[what] = text
	w.mu.Unlock()
	if !same {
		w.Log.Warn(msg, "err", err)
	}
}

// heard counts one frame, and emits the events it starts. Each listener
// calls it from its own goroutine.
func (w *PortWatch) heard(emit func(wire.Item), name string, p *port, f portlisten.Frame) {
	now := w.now()
	var events []wire.Item

	w.mu.Lock()
	switch {
	case f.BPDU != nil:
		b := f.BPDU
		p.bpdus++
		p.proto = b.Proto
		if b.Root != "" {
			p.root, p.bridge = b.Root, b.Bridge
		}
		body := map[string]string{"root": p.root, "bridge": p.bridge, "proto": b.Proto, "from": f.From}
		if p.lastBPDU.IsZero() || now.Sub(p.lastBPDU) >= bpduQuiet {
			events = append(events, event("port.bpdu_seen", "", name, body))
		}
		p.lastBPDU = now
		if b.TC {
			p.tcs++
			if p.lastTC.IsZero() || now.Sub(p.lastTC) >= tcQuiet {
				events = append(events, event("port.topology_change", "", name, body))
			}
			p.lastTC = now
		}

	case f.LLDP != nil:
		l := f.LLDP
		if l.TTL == 0 {
			if p.lldp != nil {
				events = append(events, lldpChanged(name, nil, p.lldp))
				p.lldp = nil
			}
			break
		}
		n := wire.LLDPNeighbour{Chassis: l.Chassis, Port: l.Port, Name: l.Name, PortDesc: l.PortDesc}
		if p.lldp == nil || p.lldp.Chassis != n.Chassis || p.lldp.Port != n.Port {
			events = append(events, lldpChanged(name, &n, p.lldp))
		}
		p.lldp, p.lldpUntil = &n, now.Add(time.Duration(l.TTL)*time.Second)

	case f.DHCP != nil:
		d := f.DHCP
		server := d.Server.String()
		h := p.dhcp[server]
		if h == nil {
			h = &wire.DHCPHeard{Server: server}
			p.dhcp[server] = h
		}
		h.N++
		h.MAC = f.From
		if d.Offered.IsValid() {
			h.Offered = d.Offered.String()
		}
		if d.Router.IsValid() {
			h.Router = d.Router.String()
		}
		switch {
		case p.firstDHCP == "":
			p.firstDHCP = server
		case server != p.firstDHCP && !p.second[server]:
			p.second[server] = true
			events = append(events, event("port.second_dhcp", "", name, map[string]string{
				"server": server, "mac": f.From, "first": p.firstDHCP, "offered": h.Offered,
			}))
		}

	case f.RA != nil:
		r := f.RA
		router := r.Router.String()
		h := p.ras[router]
		if h == nil {
			h = &wire.RouterHeard{Router: router}
			p.ras[router] = h
		}
		h.N++
		h.MAC, h.Lifetime, h.Prefixes = f.From, r.Lifetime, nil
		for _, pf := range r.Prefixes {
			h.Prefixes = append(h.Prefixes, pf.String())
		}
	}
	w.mu.Unlock()

	for _, e := range events {
		emit(e)
	}
}

// lldpChanged is port.lldp_changed: the neighbour now, and the one before
// as was_*; either may be none.
func lldpChanged(iface string, now, was *wire.LLDPNeighbour) wire.Item {
	body := map[string]string{}
	if now != nil {
		body["chassis"], body["port"], body["name"], body["port_desc"] = now.Chassis, now.Port, now.Name, now.PortDesc
	}
	if was != nil {
		body["was_chassis"], body["was_port"], body["was_name"] = was.Chassis, was.Port, was.Name
	}
	return event("port.lldp_changed", "", iface, body)
}

// summarise sends each heard interface's minute, and starts the next. A
// neighbour whose announcement has run out is gone.
func (w *PortWatch) summarise(emit func(wire.Item)) {
	now := w.now()
	var items []wire.Item

	w.mu.Lock()
	for _, name := range slices.Sorted(maps.Keys(w.ports)) {
		p := w.ports[name]
		if p.failed {
			continue
		}
		if p.lldp != nil && !now.Before(p.lldpUntil) {
			items = append(items, lldpChanged(name, nil, p.lldp))
			p.lldp = nil
		}
		h := wire.PortHeard{BPDUs: p.bpdus, TCs: p.tcs, LLDP: p.lldp}
		if p.bpdus > 0 {
			h.Root, h.Bridge, h.Proto = p.root, p.bridge, p.proto
		}
		for _, d := range p.dhcp {
			h.DHCP = append(h.DHCP, *d)
		}
		slices.SortFunc(h.DHCP, func(a, b wire.DHCPHeard) int { return cmp.Compare(a.Server, b.Server) })
		for _, r := range p.ras {
			h.RAs = append(h.RAs, *r)
		}
		slices.SortFunc(h.RAs, func(a, b wire.RouterHeard) int { return cmp.Compare(a.Router, b.Router) })

		body, err := json.Marshal(h)
		if err != nil {
			continue
		}
		items = append(items, wire.Item{Kind: wire.KindPort.String(), Iface: name, State: body})
		p.bpdus, p.tcs, p.proto = 0, 0, ""
		clear(p.dhcp)
		clear(p.ras)
	}
	w.mu.Unlock()

	for _, it := range items {
		emit(it)
	}
}
