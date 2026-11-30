package sentinel

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/dhcp4"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netconf"
	"github.com/jroedel/belfry/foundation/netprobe"
)

// SegmentationStance checks segmentation from inside each VLAN of a trunk
// port (docs/04, "Segmentation on a trunk port"). For each VLAN the site
// declares on the trunk, in turn, it makes the VLAN's subinterface, gets
// an address by DHCP, tries each declared target from there, and takes it
// all down again, so the sentinel's own link, on the trunk's native VLAN,
// is never touched. Each VLAN's result is a test item of the run; a
// test.finished sums them up.
//
// A try is a TCP connect to a target with a port, an ICMP echo to one
// without: nothing more, and only to what the site declared.
type SegmentationStance struct {
	Log *slog.Logger

	// Ifaces lists the interfaces, to find the trunk.
	Ifaces func() ([]ifaces.Info, error)

	// AddVLAN makes a VLAN subinterface; Lease, Release and Apply are DHCP
	// and the address on it; TCP and Ping try a target, and Resolve looks
	// a host name up through the VLAN's DNS servers. The real ones unless
	// set.
	AddVLAN func(parent string, id int) (name string, undo func() error, err error)
	Lease   func(ctx context.Context, iface string) (dhcp4.Lease, error)
	Release func(iface string, l dhcp4.Lease) error
	Apply   func(iface string, addr netip.Prefix, gw netip.Addr, metric uint32) (undo func() error, err error)
	TCP     func(ctx context.Context, addr string) (netprobe.Reach, time.Duration, error)
	Ping    func(ctx context.Context, addr netip.Addr) (netprobe.Reach, time.Duration, error)
	Resolve func(ctx context.Context, iface string, dns []netip.Addr, host string) (netip.Addr, error)

	// Internet is what "the internet" is tried as: host:port of belfry
	// itself, which the sentinel reaches anyway, so a run contacts no one
	// it doesn't already.
	Internet string

	// LeaseTimeout bounds a VLAN's DHCP: 20 seconds unless set.
	LeaseTimeout time.Duration
}

const segLeaseTimeout = 20 * time.Second

func (s *SegmentationStance) defaults() {
	if s.AddVLAN == nil {
		s.AddVLAN = netconf.AddVLAN
	}
	if s.Lease == nil {
		s.Lease = dhcp4.Get
	}
	if s.Release == nil {
		s.Release = dhcp4.Release
	}
	if s.Apply == nil {
		s.Apply = netconf.Apply
	}
	if s.TCP == nil {
		s.TCP = netprobe.TryTCP
	}
	if s.Ping == nil {
		s.Ping = netprobe.TryPing
	}
	if s.Resolve == nil {
		s.Resolve = resolveOn
	}
	if s.Ifaces == nil {
		s.Ifaces = ifaces.System().List
	}
}

// resolveOn looks host up through the first of dns, over iface alone, or
// through the system's resolver when the VLAN named none.
func resolveOn(ctx context.Context, iface string, dns []netip.Addr, host string) (netip.Addr, error) {
	r := net.DefaultResolver
	if len(dns) > 0 {
		r = netprobe.BoundResolver(iface, dns[0])
	}
	ctx, cancel := context.WithTimeout(ctx, netprobe.Timeout)
	defer cancel()
	addrs, err := r.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("%s has no IPv4 address", host)
	}
	return addrs[0].Unmap(), nil
}

// Check refuses a run this sentinel can't make, before it is accepted.
func (s *SegmentationStance) Check(set wire.StanceSet) error {
	_, err := s.params(set)
	return err
}

func (s *SegmentationStance) params(set wire.StanceSet) (wire.SegmentationParams, error) {
	s.defaults()
	var p wire.SegmentationParams
	if err := json.Unmarshal(set.Params, &p); err != nil {
		return p, fmt.Errorf("its parameters aren't what this sentinel version expects: %v", err)
	}
	switch {
	case p.Run == "":
		return p, errors.New("a segmentation run names its test run")
	case len(p.VLANs) == 0 || len(p.VLANs) > 64:
		return p, errors.New("a segmentation run tries 1 to 64 VLANs")
	}
	list, err := s.Ifaces()
	if err != nil {
		return p, fmt.Errorf("the interfaces can't be listed: %v", err)
	}
	i := slices.IndexFunc(list, func(in ifaces.Info) bool { return in.Name == p.Iface })
	switch {
	case i < 0:
		return p, fmt.Errorf("there is no interface %q here", p.Iface)
	case list[i].Wireless || list[i].VLAN != 0:
		return p, fmt.Errorf("%s is not a wired interface that can carry VLANs", p.Iface)
	}
	return p, nil
}

// Run tries each VLAN in turn, then sums up with test.finished. Stopped
// early, it takes the VLAN it is on down and still sums up.
func (s *SegmentationStance) Run(ctx context.Context, set wire.StanceSet, emit func(wire.Item)) error {
	p, err := s.params(set)
	if err != nil {
		return err
	}
	s.Log.Info("a segmentation run started", "iface", p.Iface, "vlans", len(p.VLANs))

	// A VLAN's gateway, declared or learned from its lease, for the
	// targets that name it.
	gateways := map[int]netip.Addr{}
	for _, v := range p.VLANs {
		if g, err := netip.ParseAddr(v.Gateway); err == nil {
			gateways[v.ID] = g
		}
	}

	var passed, failed, skipped, down int
	defer func() {
		body, _ := json.Marshal(map[string]any{
			"run": p.Run, "iface": p.Iface, "vlans": len(p.VLANs), "down": down,
			"passed": passed, "failed": failed, "skipped": skipped, "stopped": ctx.Err() != nil,
		})
		// An event, as every run's summary is: belfry finishes the run on it.
		emit(wire.Item{Kind: wire.KindEvent.String(), Type: "test.finished", Iface: p.Iface, Run: p.Run, Body: body})
	}()

	for _, v := range p.VLANs {
		if ctx.Err() != nil {
			return nil
		}
		r := s.vlan(ctx, p.Iface, v, gateways)
		if ctx.Err() != nil {
			return nil
		}
		if r.Failed != "" {
			down++
		}
		for _, t := range r.Tries {
			switch {
			case t.Got == "":
				skipped++
			case t.Pass:
				passed++
			default:
				failed++
			}
		}
		body, _ := json.Marshal(r)
		emit(wire.Item{Kind: wire.KindTest.String(), Type: "vlan", Iface: p.Iface, Run: p.Run, Stance: wire.StanceSegmentation.String(), Body: body})
	}
	return nil
}

// vlan brings v up, tries its targets, and takes it down again.
func (s *SegmentationStance) vlan(ctx context.Context, trunk string, v wire.SegVLAN, gateways map[int]netip.Addr) wire.SegVLANResult {
	r := wire.SegVLANResult{VLAN: v.ID, Iface: netconf.VLANName(trunk, v.ID)}
	name, undo, err := s.AddVLAN(trunk, v.ID)
	if err != nil {
		r.Failed, r.Reason = "vlan", err.Error()
		return r
	}
	r.Iface = name
	defer func() {
		if err := undo(); err != nil {
			s.Log.Warn("a VLAN subinterface couldn't be deleted", "iface", name, "err", err)
		}
	}()

	lctx, cancel := context.WithTimeout(ctx, cmp.Or(s.LeaseTimeout, segLeaseTimeout))
	lease, err := s.Lease(lctx, name)
	cancel()
	if err != nil {
		r.Failed, r.Reason = "dhcp", err.Error()
		return r
	}
	defer func() {
		if err := s.Release(name, lease); err != nil {
			s.Log.Info("a VLAN's DHCP lease couldn't be given back; it will run out", "iface", name, "err", err)
		}
	}()
	r.Addr = lease.Addr.String()
	if lease.Router.IsValid() {
		r.Gateway = lease.Router.String()
		if _, ok := gateways[v.ID]; !ok {
			gateways[v.ID] = lease.Router
		}
	}
	for _, d := range lease.DNS {
		r.DNS = append(r.DNS, d.String())
	}
	if lease.Server.IsValid() {
		r.DHCPServer = lease.Server.String()
	}

	off, err := s.Apply(name, lease.Addr, lease.Router, netconf.TestMetric)
	if err != nil {
		r.Failed, r.Reason = "dhcp", "the address couldn't be put on "+name+": "+err.Error()
		return r
	}
	defer func() {
		if err := off(); err != nil {
			s.Log.Warn("a VLAN's address couldn't be taken off", "iface", name, "err", err)
		}
	}()

	on := netprobe.OnInterface(ctx, name)
	for _, list := range []struct {
		want    string
		targets []wire.SegTarget
	}{{"must", v.Must}, {"must_not", v.MustNot}} {
		for _, t := range list.targets {
			if ctx.Err() != nil {
				return r
			}
			try := s.try(on, name, lease.DNS, t, gateways)
			try.Want = list.want
			if try.Got != "" {
				reachable := try.Got == string(netprobe.Reachable)
				try.Pass = reachable == (list.want == "must")
			}
			r.Tries = append(r.Tries, try)
		}
	}
	return r
}

// try makes one try of t over iface.
func (s *SegmentationStance) try(ctx context.Context, iface string, dns []netip.Addr, t wire.SegTarget, gateways map[int]netip.Addr) wire.SegTry {
	out := wire.SegTry{Target: t.Label}
	var (
		addr netip.Addr
		host string
	)
	switch {
	case t.Internet:
		h, port, err := net.SplitHostPort(s.Internet)
		if err != nil || s.Internet == "" {
			out.Why = "this sentinel has nothing to try the internet with"
			return out
		}
		host, t.Port = h, cmp.Or(atoi(port), 443)
	case t.VLAN != 0:
		g, ok := gateways[t.VLAN]
		if !ok {
			out.Why = fmt.Sprintf("VLAN %d's gateway isn't declared, and this run hasn't been on VLAN %d yet; declare its gateway to try it from every VLAN", t.VLAN, t.VLAN)
			return out
		}
		addr = g
	default:
		host = t.Host
	}
	if host != "" {
		if a, err := netip.ParseAddr(host); err == nil {
			addr = a
		} else if a, err := s.Resolve(ctx, iface, dns, host); err == nil {
			addr = a
		} else {
			out.Why = "it couldn't be looked up from this VLAN: " + err.Error()
			return out
		}
	}

	var (
		got  netprobe.Reach
		took time.Duration
		err  error
	)
	if t.Port != 0 {
		ap := netip.AddrPortFrom(addr, uint16(t.Port))
		out.Addr = ap.String()
		got, took, err = s.TCP(ctx, ap.String())
	} else {
		out.Addr = addr.String()
		got, took, err = s.Ping(ctx, addr)
	}
	if err != nil {
		out.Why = err.Error()
		return out
	}
	out.Got, out.MS = string(got), int(took.Milliseconds())
	return out
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
