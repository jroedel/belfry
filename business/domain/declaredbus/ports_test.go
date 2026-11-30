package declaredbus

import (
	"encoding/json/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
)

func TestCheckPorts(t *testing.T) {
	s := uuid.NewV7()
	ours := func(id uuid.UUID) bool { return id == s }

	got, err := checkPorts([]Port{
		{Sentinel: s, Iface: " eth1 ", BPDUs: "none"},
		{Sentinel: s, Iface: "eth0", BPDUs: "expected", Neighbour: " a-switch ", NeighbourPort: "gi1/0/7", DHCP: netip.MustParseAddr("192.0.2.1")},
		{Sentinel: s, Iface: "eth2"}, // declares nothing: dropped
	}, ours)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Iface != "eth0" || got[0].Neighbour != "a-switch" || got[1].Iface != "eth1" {
		t.Errorf("got %+v", got)
	}

	bad := map[string]Port{
		"someone else's":        {Sentinel: uuid.NewV7(), Iface: "eth0", BPDUs: "none"},
		"no interface":          {Sentinel: s, BPDUs: "none"},
		"a word for BPDUs":      {Sentinel: s, Iface: "eth0", BPDUs: "sometimes"},
		"a port and no name":    {Sentinel: s, Iface: "eth0", NeighbourPort: "gi1/0/7"},
		"an IPv6 DHCP server":   {Sentinel: s, Iface: "eth0", DHCP: netip.MustParseAddr("2001:db8::1")},
		"a name over the limit": {Sentinel: s, Iface: "eth0", Neighbour: strings.Repeat("a", 129)},
	}
	for name, p := range bad {
		if _, err := checkPorts([]Port{p}, ours); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := checkPorts([]Port{{Sentinel: s, Iface: "eth0", BPDUs: "none"}, {Sentinel: s, Iface: "eth0", BPDUs: "none"}}, ours); err == nil {
		t.Error("the same port twice: accepted")
	}
}

// heardRows is a minute per entry for one interface, oldest first.
func heardRows(t *testing.T, s uuid.UUID, iface string, start time.Time, minutes ...wire.PortHeard) []PortRow {
	t.Helper()
	var out []PortRow
	for i, h := range minutes {
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, PortRow{Sentinel: s, Iface: iface, At: start.Add(time.Duration(i) * time.Minute), Heard: b})
	}
	return out
}

func TestDriftPorts(t *testing.T) {
	s := uuid.NewV7()
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	gw := netip.MustParseAddr("192.0.2.1")
	doc := Doc{Ports: []Port{{Sentinel: s, Iface: "eth0", BPDUs: BPDUsNone, Neighbour: "a-switch", NeighbourPort: "gi1/0/7", DHCP: gw}}}
	active := map[uuid.UUID]bool{s: true}
	key := s.String() + "/eth0"

	switchNeighbour := &wire.LLDPNeighbour{Chassis: "02:00:5e:00:53:01", Port: "gi1/0/7", Name: "a-switch"}
	quiet := wire.PortHeard{LLDP: switchNeighbour}

	judge := func(rows []PortRow) findings {
		f := findings{evaluated: map[string]bool{}, declared: map[string]string{}}
		driftPorts(&f, doc, rows, active)
		return f
	}
	fields := func(f findings) []string {
		var out []string
		for _, d := range f.diffs {
			out = append(out, d.field+"="+d.observed)
		}
		slices.Sort(out)
		return out
	}

	t.Run("as declared", func(t *testing.T) {
		f := judge(heardRows(t, s, "eth0", at, quiet, quiet, wire.PortHeard{LLDP: switchNeighbour, DHCP: []wire.DHCPHeard{{Server: "192.0.2.1", N: 1}}}))
		if len(f.diffs) != 0 {
			t.Errorf("drift %v", fields(f))
		}
		for _, field := range []string{"bpdus", "lldp", "dhcp"} {
			if !f.evaluated[id(PartPort, key, field)] {
				t.Errorf("%s wasn't judged", field)
			}
		}
	})

	t.Run("a minute is not evidence of silence", func(t *testing.T) {
		f := judge(heardRows(t, s, "eth0", at, wire.PortHeard{}))
		if len(f.diffs) != 0 || f.evaluated[id(PartPort, key, "bpdus")] || f.evaluated[id(PartPort, key, "lldp")] {
			t.Errorf("one quiet minute judged: %v %v", fields(f), f.evaluated)
		}
		if f.declared[id(PartPort, key, "bpdus")] != "none" {
			t.Errorf("declared %v", f.declared)
		}
	})

	t.Run("everything different", func(t *testing.T) {
		other := &wire.LLDPNeighbour{Chassis: "02:00:5e:00:53:09", Port: "7", Name: "b-switch"}
		heard := wire.PortHeard{BPDUs: 30, Root: "8000.02005e005309", LLDP: other,
			DHCP: []wire.DHCPHeard{{Server: "192.0.2.1", N: 1}, {Server: "192.0.2.9", N: 1}}}
		f := judge(heardRows(t, s, "eth0", at, heard))
		want := []string{"bpdus=heard, root bridge 8000.02005e005309", "dhcp=192.0.2.1, 192.0.2.9", "lldp=b-switch port 7"}
		if g := fields(f); !slices.Equal(g, want) {
			t.Errorf("drift %v, want %v", g, want)
		}
	})

	t.Run("BPDUs expected and gone quiet", func(t *testing.T) {
		expect := doc
		expect.Ports = []Port{{Sentinel: s, Iface: "eth0", BPDUs: BPDUsExpected}}
		f := findings{evaluated: map[string]bool{}, declared: map[string]string{}}
		driftPorts(&f, expect, heardRows(t, s, "eth0", at, quiet, quiet, quiet), active)
		if g := fields(f); !slices.Equal(g, []string{"bpdus=none"}) {
			t.Errorf("drift %v", g)
		}
	})

	t.Run("a neighbour named by its chassis", func(t *testing.T) {
		byChassis := doc
		byChassis.Ports = []Port{{Sentinel: s, Iface: "eth0", Neighbour: "02:00:5E:00:53:01"}}
		f := findings{evaluated: map[string]bool{}, declared: map[string]string{}}
		driftPorts(&f, byChassis, heardRows(t, s, "eth0", at, quiet), active)
		if len(f.diffs) != 0 {
			t.Errorf("drift %v", fields(f))
		}
	})
}

func TestAdoptPorts(t *testing.T) {
	a, b := uuid.NewV7(), uuid.NewV7()
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	neighbour := &wire.LLDPNeighbour{Chassis: "02:00:5e:00:53:01", Port: "gi1/0/7", Name: "a-switch"}

	// a's eth0: BPDUs most minutes, the switch, one DHCP server.
	var aRows []wire.PortHeard
	for i := range 90 {
		h := wire.PortHeard{LLDP: neighbour}
		if i%3 != 0 {
			h.BPDUs = 30
		}
		if i == 5 {
			h.DHCP = []wire.DHCPHeard{{Server: "192.0.2.1", N: 1}}
		}
		aRows = append(aRows, h)
	}
	// b's eth0: two hours of nothing, and two DHCP servers.
	var bRows []wire.PortHeard
	for i := range 120 {
		var h wire.PortHeard
		if i == 10 || i == 70 {
			h.DHCP = []wire.DHCPHeard{{Server: "192.0.2.1", N: 1}}
		}
		if i == 40 {
			h.DHCP = []wire.DHCPHeard{{Server: "192.0.2.9", N: 1}}
		}
		bRows = append(bRows, h)
	}
	rows := append(heardRows(t, a, "eth0", at, aRows...), heardRows(t, b, "eth0", at, bRows...)...)

	var notes []Finding
	got := adoptPorts(rows, &notes)
	byS := map[uuid.UUID]Port{}
	for _, p := range got {
		byS[p.Sentinel] = p
	}

	want := Port{Sentinel: a, Iface: "eth0", BPDUs: BPDUsExpected, Neighbour: "a-switch", NeighbourPort: "gi1/0/7", DHCP: netip.MustParseAddr("192.0.2.1")}
	if byS[a] != want {
		t.Errorf("a: %+v, want %+v", byS[a], want)
	}
	if p := byS[b]; p.BPDUs != BPDUsNone || p.DHCP.IsValid() || p.Neighbour != "" {
		t.Errorf("b: %+v", p)
	}
	second := slices.ContainsFunc(notes, func(n Finding) bool {
		return n.Sentinel == b && !n.Seen && strings.Contains(n.Says, "192.0.2.1 (2 minutes), 192.0.2.9 (1 minute)")
	})
	if !second {
		t.Errorf("no finding for b's second DHCP server: %+v", notes)
	}

	// What adoption drafts is a document Check takes.
	if _, err := Check(Doc{Ports: got}, []uuid.UUID{a, b}); err != nil {
		t.Error(err)
	}
}
