package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/dhcp4"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netprobe"
)

// A segmentation run brings each VLAN up in turn, tries its targets from
// inside it, and takes everything down again; a VLAN that can't come up,
// or a target it can't name yet, is reported as such, not as a pass.
func TestSegmentationTriesEachVLAN(t *testing.T) {
	var (
		made, deleted, released, applied, removed []string
		tried                                     []string
	)
	leases := map[string]dhcp4.Lease{
		"eth0.20": {Addr: netip.MustParsePrefix("198.51.100.10/24"), Router: netip.MustParseAddr("198.51.100.1"), DNS: []netip.Addr{netip.MustParseAddr("198.51.100.1")}, Server: netip.MustParseAddr("198.51.100.1")},
		"eth0.30": {Addr: netip.MustParsePrefix("203.0.113.10/24"), Router: netip.MustParseAddr("203.0.113.1")},
	}
	reach := map[string]netprobe.Reach{
		"192.0.2.80:443": netprobe.Reachable, // belfry, "the internet"
		"192.0.2.53:53":  netprobe.Filtered,
		"198.51.100.1":   netprobe.Unreachable,
		"192.0.2.10:631": netprobe.Reachable,
		"203.0.113.1":    netprobe.Filtered,
	}
	s := &SegmentationStance{
		Log:      slog.New(slog.DiscardHandler),
		Internet: "belfry.example.org:443",
		Ifaces: func() ([]ifaces.Info, error) {
			return []ifaces.Info{{Name: "eth0", Up: true}, {Name: "wlan0", Wireless: true}}, nil
		},
		AddVLAN: func(parent string, id int) (string, func() error, error) {
			if id == 40 {
				return "", nil, errors.New("the switch port isn't a trunk")
			}
			name := fmt.Sprintf("%s.%d", parent, id)
			made = append(made, name)
			return name, func() error { deleted = append(deleted, name); return nil }, nil
		},
		Lease: func(ctx context.Context, iface string) (dhcp4.Lease, error) {
			if l, ok := leases[iface]; ok {
				return l, nil
			}
			return dhcp4.Lease{}, errors.New("no offer")
		},
		Release: func(iface string, _ dhcp4.Lease) error { released = append(released, iface); return nil },
		Apply: func(iface string, addr netip.Prefix, gw netip.Addr, metric uint32) (func() error, error) {
			applied = append(applied, iface)
			return func() error { removed = append(removed, iface); return nil }, nil
		},
		TCP: func(ctx context.Context, addr string) (netprobe.Reach, time.Duration, error) {
			tried = append(tried, addr)
			return reach[addr], 3 * time.Millisecond, nil
		},
		Ping: func(ctx context.Context, a netip.Addr) (netprobe.Reach, time.Duration, error) {
			tried = append(tried, a.String())
			return reach[a.String()], time.Millisecond, nil
		},
		Resolve: func(ctx context.Context, iface string, dns []netip.Addr, host string) (netip.Addr, error) {
			switch host {
			case "belfry.example.org":
				return netip.MustParseAddr("192.0.2.80"), nil
			case "printer.example.org":
				return netip.MustParseAddr("192.0.2.10"), nil
			}
			return netip.Addr{}, errors.New("no such host")
		},
	}

	params := func(iface string, vlans ...wire.SegVLAN) wire.StanceSet {
		b, _ := json.Marshal(wire.SegmentationParams{Iface: iface, VLANs: vlans, Run: "r1"})
		return wire.StanceSet{ID: "s1", Stance: wire.StanceSegmentation, Params: b}
	}
	target := func(label string, tg wire.SegTarget) wire.SegTarget { tg.Label = label; return tg }
	staff := wire.SegVLAN{ID: 20, Name: "staff",
		Must:    []wire.SegTarget{target("internet", wire.SegTarget{Internet: true}), target("192.0.2.53:53", wire.SegTarget{Host: "192.0.2.53", Port: 53})},
		MustNot: []wire.SegTarget{target("vlan 30", wire.SegTarget{VLAN: 30})},
	}
	guests := wire.SegVLAN{ID: 30, Name: "guests",
		MustNot: []wire.SegTarget{target("vlan 20", wire.SegTarget{VLAN: 20}), target("printer.example.org:631", wire.SegTarget{Host: "printer.example.org", Port: 631}),
			target("nowhere.example.org", wire.SegTarget{Host: "nowhere.example.org"})},
	}
	cameras := wire.SegVLAN{ID: 40, Must: []wire.SegTarget{target("internet", wire.SegTarget{Internet: true})}}
	quiet := wire.SegVLAN{ID: 50}

	for _, bad := range []wire.StanceSet{params("wlan0", staff), params("eth9", staff), params("eth0")} {
		if err := s.Check(bad); err == nil {
			t.Errorf("%s was accepted", bad.Params)
		}
	}

	var items []wire.Item
	if err := s.Run(t.Context(), params("eth0", staff, guests, cameras, quiet), func(it wire.Item) { items = append(items, it) }); err != nil {
		t.Fatal(err)
	}
	if len(items) != 5 || items[4].Type != "test.finished" || items[4].Kind != wire.KindEvent.String() || items[4].Run != "r1" {
		t.Fatalf("items = %+v", items)
	}
	results := map[int]wire.SegVLANResult{}
	for _, it := range items[:4] {
		var r wire.SegVLANResult
		if it.Type != "vlan" || it.Run != "r1" || it.Stance != "segmentation" || json.Unmarshal(it.Body, &r) != nil {
			t.Fatalf("a VLAN item = %+v", it)
		}
		results[r.VLAN] = r
	}

	got := func(r wire.SegVLANResult) string {
		var out []string
		for _, tr := range r.Tries {
			out = append(out, fmt.Sprintf("%s %s=%s pass=%v", tr.Want, tr.Target, tr.Got, tr.Pass))
		}
		return strings.Join(out, "; ")
	}
	if r := results[20]; r.Addr != "198.51.100.10/24" || r.Gateway != "198.51.100.1" || r.DHCPServer != "198.51.100.1" ||
		got(r) != "must internet=reachable pass=true; must 192.0.2.53:53=filtered pass=false; must_not vlan 30= pass=false" ||
		!strings.Contains(r.Tries[2].Why, "VLAN 30's gateway isn't declared") {
		t.Errorf("VLAN 20 = %+v\n%s", r, got(r))
	}
	if r := results[30]; got(r) != "must_not vlan 20=unreachable pass=true; must_not printer.example.org:631=reachable pass=false; must_not nowhere.example.org= pass=false" ||
		r.Tries[1].Addr != "192.0.2.10:631" || !strings.Contains(r.Tries[2].Why, "couldn't be looked up") {
		t.Errorf("VLAN 30 = %+v\n%s", r, got(r))
	}
	if r := results[40]; r.Failed != "vlan" || !strings.Contains(r.Reason, "isn't a trunk") || len(r.Tries) != 0 {
		t.Errorf("VLAN 40 = %+v", r)
	}
	if r := results[50]; r.Failed != "dhcp" || r.Reason != "no offer" {
		t.Errorf("VLAN 50 = %+v", r)
	}

	// Everything made was taken down, each VLAN before the next came up.
	if !slices.Equal(made, []string{"eth0.20", "eth0.30", "eth0.50"}) || !slices.Equal(deleted, made) ||
		!slices.Equal(released, []string{"eth0.20", "eth0.30"}) || !slices.Equal(removed, applied) {
		t.Errorf("made %v, deleted %v, released %v, applied %v, removed %v", made, deleted, released, applied, removed)
	}
	var sum map[string]any
	json.Unmarshal(items[4].Body, &sum)
	if sum["passed"] != 2.0 || sum["failed"] != 2.0 || sum["skipped"] != 2.0 || sum["down"] != 2.0 {
		t.Errorf("test.finished = %v", sum)
	}
	if slices.Contains(tried, "203.0.113.1") {
		t.Errorf("VLAN 30's gateway was tried from VLAN 20 before the run had been on VLAN 30: %v", tried)
	}
}
