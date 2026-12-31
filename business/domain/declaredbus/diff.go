package declaredbus

import (
	"slices"
	"strconv"
	"strings"
	"uuid"
)

// Change is one difference between two declared states: an item added or
// removed (Field is empty), or one field of it changed.
type Change struct {
	Part Part

	// Sentinel is the sentinel a placement or link is for; Item is the
	// interface, the network's name ("" for a hidden network), or the
	// threshold's name.
	Sentinel uuid.UUID
	Item     string

	Field    string
	From, To string
}

// Diff is every change from a to b, part by part, in the order the console
// shows them. Both are expected checked (Check), so items are in order.
func Diff(a, b Doc) []Change {
	var out []Change

	out = append(out, diffItems(PartSentinels, a.Sentinels, b.Sentinels,
		func(p Placement) (uuid.UUID, string) { return p.Sentinel, "" }, placementFields)...)
	out = append(out, diffItems(PartLinks, a.Links, b.Links,
		func(l Link) (uuid.UUID, string) { return l.Sentinel, l.Iface }, linkFields)...)
	out = append(out, diffItems(PartNetworks, a.Networks, b.Networks,
		func(n Network) (uuid.UUID, string) { return uuid.UUID{}, n.SSID }, networkChanges)...)

	for _, name := range b.Neighbours {
		if !slices.Contains(a.Neighbours, name) {
			out = append(out, Change{Part: PartNeighbours, Item: name, To: "a neighbour"})
		}
	}
	for _, name := range a.Neighbours {
		if !slices.Contains(b.Neighbours, name) {
			out = append(out, Change{Part: PartNeighbours, Item: name, From: "a neighbour"})
		}
	}

	out = append(out, diffItems(PartVLANs, a.VLANs, b.VLANs, vlanKey, vlanFields)...)
	out = append(out, diffChanged(PartReachability, a.VLANs, b.VLANs, vlanKey, reachFields)...)
	out = append(out, diffItems(PartPort, a.Ports, b.Ports, portKey, portFields)...)

	ta, tb := thresholdFields(a.Thresholds), thresholdFields(b.Thresholds)
	for i, f := range ta {
		if f.value != tb[i].value {
			out = append(out, Change{Part: PartThresholds, Item: f.name, From: f.value, To: tb[i].value})
		}
	}

	return out
}

// Field is one field of an item, as text, for the diff and for showing
// a version.
type Field struct{ Name, Value string }

type field = struct{ name, value string }

func diffItems[T any](part Part, a, b []T, key func(T) (uuid.UUID, string), fields func(T) []field) []Change {
	var out []Change
	find := func(in []T, s uuid.UUID, k string) (T, bool) {
		for _, x := range in {
			if xs, xk := key(x); xs == s && xk == k {
				return x, true
			}
		}
		var zero T
		return zero, false
	}

	for _, y := range b {
		s, k := key(y)
		x, found := find(a, s, k)
		if !found {
			out = append(out, Change{Part: part, Sentinel: s, Item: k, To: summary(fields(y))})
			continue
		}
		fx, fy := fields(x), fields(y)
		for i := range fy {
			if fx[i].value != fy[i].value {
				out = append(out, Change{Part: part, Sentinel: s, Item: k, Field: fy[i].name, From: fx[i].value, To: fy[i].value})
			}
		}
	}
	for _, x := range a {
		s, k := key(x)
		if _, found := find(b, s, k); !found {
			out = append(out, Change{Part: part, Sentinel: s, Item: k, From: summary(fields(x))})
		}
	}
	return out
}

// diffChanged is diffItems for a second set of an item's fields: only
// their changes on items both sides have, and those declared on an item
// added, since its adding is listed with the first set.
func diffChanged[T any](part Part, a, b []T, key func(T) (uuid.UUID, string), fields func(T) []field) []Change {
	var out []Change
	for _, c := range diffItems(part, a, b, key, fields) {
		if c.Field != "" || (c.To != "" && c.To != "declared") {
			out = append(out, c)
		}
	}
	return out
}

// summary is an item's declared fields in one line.
func summary(fs []field) string {
	var parts []string
	for _, f := range fs {
		if f.value != "" && f.value != "not declared" {
			parts = append(parts, f.name+" "+f.value)
		}
	}
	if len(parts) == 0 {
		return "declared"
	}
	return strings.Join(parts, ", ")
}

func placementFields(p Placement) []field { return []field{{"place", p.Place}} }

func linkFields(l Link) []field {
	vlan := "untagged"
	if l.VLAN != 0 {
		vlan = strconv.Itoa(l.VLAN)
	}
	return []field{
		{"network", orNot(l.SSID)},
		{"bands", bands(l.Bands)},
		{"vlan", vlan},
		{"subnet", orNot(prefix(l))},
		{"gateway", orNot(gateway(l))},
		{"speed", orNot(mbps(l.SpeedMbps))},
		{"duplex", orNot(l.Duplex)},
	}
}

func networkFields(n Network) []field {
	ft := "not offered"
	if n.FT {
		ft = "offered"
	}
	channels := "auto"
	if len(n.Channels) > 0 {
		cs := make([]string, len(n.Channels))
		for i, c := range n.Channels {
			cs[i] = strconv.Itoa(c)
		}
		channels = strings.Join(cs, " ")
	}
	return []field{
		{"security", n.Security},
		{"fast roaming", ft},
		{"pmf", n.PMF},
		{"bands", bands(n.Bands)},
		{"channels", channels},
	}
}

// networkChanges is networkFields with the sentinels expected to hear it,
// by id: a diff names them, and whoever shows it puts their names in.
func networkChanges(n Network) []field {
	ids := make([]string, len(n.HeardBy))
	for i, id := range n.HeardBy {
		ids[i] = id.String()
	}
	return append(networkFields(n), field{"heard by", orNot(strings.Join(ids, ", "))})
}

func thresholdFields(t Thresholds) []field {
	e := t.Effective()
	return []field{
		{"weak signal", strconv.Itoa(e.WeakDBm) + " dBm"},
		{"slow gateway", strconv.Itoa(e.GatewayMS) + " ms"},
		{"gateway loss", strconv.Itoa(e.GatewayLossPct) + "%"},
		{"slow DNS", strconv.Itoa(e.DNSMS) + " ms"},
		{"slow DoT", strconv.Itoa(e.DoTMS) + " ms"},
		{"slow HTTP", strconv.Itoa(e.HTTPMS) + " ms"},
	}
}

// Fields are an item's fields as text, as the console shows a version. A
// network's leave out HeardBy, which needs the sentinels' names.
func (l Link) Fields() []Field       { return exported(linkFields(l)) }
func (n Network) Fields() []Field    { return exported(networkFields(n)) }
func (t Thresholds) Fields() []Field { return exported(thresholdFields(t)) }
func exported(fs []field) []Field {
	out := make([]Field, len(fs))
	for i, f := range fs {
		out[i] = Field{Name: f.name, Value: f.value}
	}
	return out
}

func orNot(s string) string {
	if s == "" {
		return "not declared"
	}
	return s
}

func bands(bs []string) string {
	if len(bs) == 0 {
		return "any"
	}
	return strings.Join(bs, ", ") + " GHz"
}

func mbps(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n) + " Mbit/s"
}

func prefix(l Link) string {
	if !l.Subnet.IsValid() {
		return ""
	}
	return l.Subnet.String()
}

func gateway(l Link) string {
	if !l.Gateway.IsValid() {
		return ""
	}
	return l.Gateway.String()
}
