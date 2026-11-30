package declaredbus

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
)

// Port is what one wired sentinel interface should hear on its port
// (docs/06, "Port"), as port listen reports it. A field left empty
// declares nothing, and raises no drift.
type Port struct {
	Sentinel uuid.UUID `json:"sentinel"`
	Iface    string    `json:"iface"`

	// BPDUs is BPDUsExpected or BPDUsNone: whether spanning-tree BPDUs
	// should arrive on the port.
	BPDUs string `json:"bpdus,omitzero"`

	// Neighbour is the LLDP neighbour expected: its system name, or its
	// chassis id when it sends no name. NeighbourPort is the port id it
	// should announce, and needs a Neighbour.
	Neighbour     string `json:"neighbour,omitzero"`
	NeighbourPort string `json:"neighbour_port,omitzero"`

	// DHCP is the one DHCP server expected: its identifier, as its replies
	// carry it.
	DHCP netip.Addr `json:"dhcp,omitzero"`
}

// What a port's BPDUs may be declared as.
const (
	BPDUsExpected = "expected"
	BPDUsNone     = "none"
)

// maxPorts is how many ports a document may declare, as many as links.
const maxPorts = 64

// maxNeighbour is the longest neighbour name or port id, as port listen
// keeps them (foundation/portlisten).
const maxNeighbour = 128

// checkPorts normalises the declared ports, dropping any that declare
// nothing, and refuses what can't be declared.
func checkPorts(ports []Port, ours func(uuid.UUID) bool) ([]Port, error) {
	if len(ports) > maxPorts {
		return nil, invalid("declare at most %d ports", maxPorts)
	}
	var out []Port
	for _, p := range ports {
		p.Iface, p.BPDUs = strings.TrimSpace(p.Iface), strings.TrimSpace(p.BPDUs)
		p.Neighbour, p.NeighbourPort = strings.TrimSpace(p.Neighbour), strings.TrimSpace(p.NeighbourPort)
		switch {
		case p.BPDUs == "" && p.Neighbour == "" && p.NeighbourPort == "" && !p.DHCP.IsValid():
			continue
		case !ours(p.Sentinel):
			return nil, invalid("a port names a sentinel that isn't at this site")
		case p.Iface == "" || len(p.Iface) > maxIface:
			return nil, invalid("each port names its wired interface, such as eth0")
		case p.BPDUs != "" && p.BPDUs != BPDUsExpected && p.BPDUs != BPDUsNone:
			return nil, invalid("BPDUs on a port are expected or none")
		case p.NeighbourPort != "" && p.Neighbour == "":
			return nil, invalid("a neighbour's port on %s needs the neighbour's name", p.Iface)
		case len(p.Neighbour) > maxNeighbour || len(p.NeighbourPort) > maxNeighbour:
			return nil, invalid("a neighbour's name or port is at most %d characters", maxNeighbour)
		case p.DHCP.IsValid() && !p.DHCP.Is4():
			return nil, invalid("a DHCP server is an IPv4 address, such as 192.0.2.1")
		case slices.ContainsFunc(out, func(o Port) bool { return o.Sentinel == p.Sentinel && o.Iface == p.Iface }):
			return nil, invalid("the port %s is declared twice for one sentinel", p.Iface)
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Port) int {
		return cmp.Or(a.Sentinel.Compare(b.Sentinel), cmp.Compare(a.Iface, b.Iface))
	})
	return out, nil
}

func portKey(p Port) (uuid.UUID, string) { return p.Sentinel, p.Iface }

func portFields(p Port) []field {
	var dhcp string
	if p.DHCP.IsValid() {
		dhcp = p.DHCP.String()
	}
	return []field{{"BPDUs", orNot(p.BPDUs)}, {"LLDP neighbour", orNot(neighbourText(p))}, {"DHCP server", orNot(dhcp)}}
}

// Fields are a port's fields as text, as the console shows a version.
func (p Port) Fields() []Field { return exported(portFields(p)) }

// neighbourText is the declared neighbour as drift shows it: "a-switch
// port gi1/0/7".
func neighbourText(p Port) string {
	if p.Neighbour == "" || p.NeighbourPort == "" {
		return p.Neighbour
	}
	return p.Neighbour + " port " + p.NeighbourPort
}

// PortRow is one port item as stored: a minute of what an interface heard
// (wire.PortHeard).
type PortRow struct {
	Sentinel uuid.UUID
	Iface    string
	At       time.Time
	Heard    jsontext.Value
}

// portSilence is how many minutes of port listen must have been heard for
// their silence to be evidence: a bridge sends a BPDU every two seconds
// and LLDP every thirty, so three quiet minutes mean none is coming. A
// sentinel that has just started has sent one, maybe partial.
const portSilence = 3

// heardOn is what an interface's port rows add up to.
type heardOn struct {
	minutes, bpduMinutes int
	root                 string
	// lldp is the newest neighbour heard; lldps how many minutes each
	// was heard in.
	lldp   *wire.LLDPNeighbour
	lldps  map[string]int
	lldpOf map[string]wire.LLDPNeighbour
	// dhcp is how many minutes each DHCP server was heard in.
	dhcp map[string]int
}

// sumPorts adds up rows, which are in time order, by sentinel and
// interface.
func sumPorts(rows []PortRow) map[string]*heardOn {
	out := map[string]*heardOn{}
	for _, r := range rows {
		var h wire.PortHeard
		if json.Unmarshal(r.Heard, &h) != nil {
			continue
		}
		key := r.Sentinel.String() + "/" + r.Iface
		s := out[key]
		if s == nil {
			s = &heardOn{lldps: map[string]int{}, lldpOf: map[string]wire.LLDPNeighbour{}, dhcp: map[string]int{}}
			out[key] = s
		}
		s.minutes++
		if h.BPDUs > 0 {
			s.bpduMinutes++
			s.root = h.Root
		}
		if h.LLDP != nil {
			s.lldp = h.LLDP
			s.lldps[lldpText(*h.LLDP)]++
			s.lldpOf[lldpText(*h.LLDP)] = *h.LLDP
		}
		for _, d := range h.DHCP {
			s.dhcp[d.Server]++
		}
	}
	return out
}

// lldpText is a neighbour as heard, in the words a port declares it.
func lldpText(n wire.LLDPNeighbour) string {
	return cmp.Or(n.Name, n.Chassis) + " port " + n.Port
}

// lldpMatches reports whether a heard neighbour is the declared one: by
// its name or its chassis id, and by its port when one is declared.
func lldpMatches(p Port, n wire.LLDPNeighbour) bool {
	switch {
	case !strings.EqualFold(p.Neighbour, n.Name) && !strings.EqualFold(p.Neighbour, n.Chassis):
		return false
	case p.NeighbourPort != "" && !strings.EqualFold(p.NeighbourPort, n.Port):
		return false
	}
	return true
}

// driftPorts compares each declared port with the last 15 minutes of what
// its interface heard (docs/06, "Drift"):
//
//   - BPDUs expected and none heard in three or more minutes, or declared
//     none and some heard;
//   - a neighbour declared and another, or none in three or more minutes,
//     heard;
//   - a DHCP server declared and another one heard. DHCP replies are rare
//     on a port, so a window with none is no evidence either way.
func driftPorts(f *findings, doc Doc, rows []PortRow, active map[uuid.UUID]bool) {
	heard := sumPorts(rows)
	for _, p := range doc.Ports {
		if !active[p.Sentinel] {
			continue
		}
		key := p.Sentinel.String() + "/" + p.Iface
		var dhcp string
		if p.DHCP.IsValid() {
			dhcp = p.DHCP.String()
		}
		declared := map[string]string{"bpdus": p.BPDUs, "lldp": neighbourText(p), "dhcp": dhcp}
		for field, v := range declared {
			if v != "" {
				f.declared[id(PartPort, key, field)] = v
			}
		}

		s := heard[key]
		if s == nil {
			continue
		}
		diff := func(field, observed string) {
			f.diffs = append(f.diffs, difference{part: PartPort, sentinel: p.Sentinel, key: key, iface: p.Iface,
				item: p.Iface + " port", field: field, declared: declared[field], observed: observed})
		}

		if p.BPDUs != "" && (s.minutes >= portSilence || s.bpduMinutes > 0) {
			f.evaluated[id(PartPort, key, "bpdus")] = true
			switch {
			case p.BPDUs == BPDUsExpected && s.bpduMinutes == 0:
				diff("bpdus", "none")
			case p.BPDUs == BPDUsNone && s.bpduMinutes > 0:
				diff("bpdus", "heard, root bridge "+s.root)
			}
		}

		if p.Neighbour != "" && (s.minutes >= portSilence || s.lldp != nil) {
			f.evaluated[id(PartPort, key, "lldp")] = true
			switch {
			case s.lldp == nil:
				diff("lldp", "none")
			case !lldpMatches(p, *s.lldp):
				diff("lldp", lldpText(*s.lldp))
			}
		}

		if dhcp != "" && len(s.dhcp) > 0 {
			f.evaluated[id(PartPort, key, "dhcp")] = true
			if servers := slices.Sorted(maps.Keys(s.dhcp)); len(servers) > 1 || servers[0] != dhcp {
				diff("dhcp", strings.Join(servers, ", "))
			}
		}
	}
}

// adoptPorts drafts each wired interface's port from a week of what it
// heard: BPDUs expected when they arrived in at least half its minutes,
// none when not one arrived in an hour or more; the neighbour heard in at
// least half; the DHCP server when only one answered. More than one is a
// finding, not something to declare as normal.
func adoptPorts(rows []PortRow, notes *[]Finding) []Port {
	var out []Port
	sums := sumPorts(rows)
	for _, key := range slices.Sorted(maps.Keys(sums)) {
		s := sums[key]
		sentinel, iface, _ := strings.Cut(key, "/")
		sid, err := uuid.Parse(sentinel)
		if err != nil {
			continue
		}
		p := Port{Sentinel: sid, Iface: iface}

		switch {
		case s.bpduMinutes*2 >= s.minutes && s.bpduMinutes > 0:
			p.BPDUs = BPDUsExpected
		case s.bpduMinutes == 0 && s.minutes >= 60:
			p.BPDUs = BPDUsNone
		}

		for _, text := range slices.Sorted(maps.Keys(s.lldps)) {
			if n := s.lldpOf[text]; s.lldps[text]*2 >= s.minutes {
				p.Neighbour, p.NeighbourPort = cmp.Or(n.Name, n.Chassis), n.Port
			}
		}

		servers := slices.Sorted(maps.Keys(s.dhcp))
		switch len(servers) {
		case 0:
		case 1:
			p.DHCP, _ = netip.ParseAddr(servers[0])
		default:
			heard := make([]string, len(servers))
			for i, srv := range servers {
				heard[i] = fmt.Sprintf("%s (%s)", srv, minutes(s.dhcp[srv]))
			}
			*notes = append(*notes, Finding{Part: PartPort, Sentinel: sid, Item: iface,
				Says: "more than one DHCP server answered on this port: " + strings.Join(heard, ", ") + "; declare the one that should"})
		}

		*notes = append(*notes, Finding{Part: PartPort, Sentinel: sid, Item: iface, Seen: true,
			Says: "heard for " + minutes(s.minutes) + ", with BPDUs in " + minutes(s.bpduMinutes)})
		if p.BPDUs != "" || p.Neighbour != "" || p.DHCP.IsValid() {
			out = append(out, p)
		}
	}
	return out
}

func minutes(n int) string {
	if n == 1 {
		return "1 minute"
	}
	return strconv.Itoa(n) + " minutes"
}

// ExpectsBPDUs reports whether the site's current version declares BPDUs
// expected on a sentinel's interface: the Port topology alert stays quiet
// for those (docs/07).
func (b *Business) ExpectsBPDUs(ctx context.Context, siteID, sentinelID uuid.UUID, iface string) (bool, error) {
	v, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return false, fmt.Errorf("reading the declared state: %w", err)
	}
	return slices.ContainsFunc(v.Doc.Ports, func(p Port) bool {
		return p.Sentinel == sentinelID && p.Iface == iface && p.BPDUs == BPDUsExpected
	}), nil
}
