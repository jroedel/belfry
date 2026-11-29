package declaredbus

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
	"uuid"
)

// VLANs and reachability (docs/06, "The declared state"). A sentinel on a
// trunk port can bring each VLAN up in turn and try, from inside it, what
// must and must not be reachable: segmentation (docs/04). Its VLANs are
// declared per trunk interface, and each VLAN carries its own reachability:
// what a firewall rule should let it reach, and what it should block.
//
// They are a flat list, each naming its sentinel and interface, as links
// are: a trunk has no fields of its own, and a flat list diffs, edits and
// reads more plainly than a nested one.

// VLAN is one VLAN tagged on a sentinel's trunk port.
type VLAN struct {
	Sentinel uuid.UUID `json:"sentinel"`
	Iface    string    `json:"iface"`
	ID       int       `json:"id"`

	// Name is what the site calls it: "staff", "guests", "cameras".
	Name string `json:"name,omitzero"`

	// Subnet and Gateway are what its DHCP server should hand out; empty
	// declares nothing.
	Subnet  netip.Prefix `json:"subnet,omitzero"`
	Gateway netip.Addr   `json:"gateway,omitzero"`

	// Must and MustNot are what must be reachable from it, and what must
	// not be.
	Must    []Target `json:"must,omitzero"`
	MustNot []Target `json:"must_not,omitzero"`
}

// Target is what a reachability check tries from a VLAN: a host (an
// address or a DNS name), another VLAN's gateway, or the internet; with a
// TCP port, a connect to it, and without one, an ICMP echo. Exactly one of
// Host, VLAN and Internet is set.
type Target struct {
	Host     string `json:"host,omitzero"`
	VLAN     int    `json:"vlan,omitzero"`
	Internet bool   `json:"internet,omitzero"`
	Port     int    `json:"port,omitzero"`
}

// Limits on VLANs and reachability, far above a real site.
const (
	maxVLANs    = 64
	maxTargets  = 32
	maxVLANName = 32
	maxHost     = 253
)

// String is t as a person writes it, and ParseTarget reads: 192.0.2.1,
// 192.0.2.1:443, [2001:db8::1]:443, printer.example.org:631, vlan 10,
// vlan 10:22, internet.
func (t Target) String() string {
	var host string
	switch {
	case t.Internet:
		return "internet"
	case t.VLAN != 0:
		host = "vlan " + strconv.Itoa(t.VLAN)
	default:
		host = t.Host
	}
	if t.Port == 0 {
		return host
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(t.Port)
}

// ParseTarget reads a target as String writes it.
func ParseTarget(s string) (Target, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "internet" || s == "the internet" {
		return Target{Internet: true}, nil
	}
	// "vlan 10", "vlan10:22"; a host name that starts with vlan is a host.
	rest, isVLAN := strings.CutPrefix(s, "vlan")
	id, port, _ := strings.Cut(strings.TrimSpace(rest), ":")
	if n, err := strconv.Atoi(strings.TrimSpace(id)); isVLAN && err == nil {
		t := Target{VLAN: n}
		if n < 1 || n > 4094 {
			return Target{}, invalid("%q: a VLAN's id is between 1 and 4094", s)
		}
		if port != "" {
			if t.Port, err = parsePort(port); err != nil {
				return Target{}, err
			}
		}
		return t, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return Target{Host: a.String()}, nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return Target{}, invalid("%q: a port is from 1 to 65535", s)
		}
		return Target{Host: ap.Addr().String(), Port: int(ap.Port())}, nil
	}
	host, port, hasPort := strings.Cut(s, ":")
	t := Target{Host: host}
	if hasPort {
		var err error
		if t.Port, err = parsePort(port); err != nil {
			return Target{}, err
		}
	}
	if !hostName(host) {
		return Target{}, invalid("%q is not an address or a host name; write 192.0.2.1, printer.example.org:631, vlan 10 or internet", s)
	}
	return t, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, invalid("%q: a port is from 1 to 65535", s)
	}
	return p, nil
}

// hostName reports whether s is a DNS name: dot-separated labels of
// letters, digits and hyphens, none starting or ending with a hyphen.
func hostName(s string) bool {
	if s == "" || len(s) > maxHost {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(s, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// ParseTargets reads targets separated by commas or new lines.
func ParseTargets(s string) ([]Target, error) {
	var out []Target
	for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
		if strings.TrimSpace(part) == "" {
			continue
		}
		t, err := ParseTarget(part)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// Targets writes targets as ParseTargets reads them.
func Targets(ts []Target) string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.String()
	}
	return strings.Join(out, ", ")
}

// checkVLANs normalises vlans and refuses what can't be declared, as Check
// does for the rest.
func checkVLANs(vlans []VLAN, ours func(uuid.UUID) bool) ([]VLAN, error) {
	if len(vlans) > maxVLANs {
		return nil, invalid("declare at most %d VLANs", maxVLANs)
	}
	var out []VLAN
	for _, v := range vlans {
		v.Iface, v.Name = strings.TrimSpace(v.Iface), strings.Join(strings.Fields(v.Name), " ")
		switch {
		case !ours(v.Sentinel):
			return nil, invalid("a VLAN names a sentinel that isn't at this site")
		case v.Iface == "" || len(v.Iface) > maxIface:
			return nil, invalid("each VLAN names the trunk interface it is tagged on, such as eth0")
		case v.ID < 1 || v.ID > 4094:
			return nil, invalid("a VLAN's id is between 1 and 4094")
		case utf8.RuneCountInString(v.Name) > maxVLANName:
			return nil, invalid("a VLAN's name is at most %d characters", maxVLANName)
		case v.Subnet.IsValid() && v.Gateway.IsValid() && !v.Subnet.Contains(v.Gateway):
			return nil, invalid("VLAN %d's gateway %s isn't in its subnet %s", v.ID, v.Gateway, v.Subnet)
		case slices.ContainsFunc(out, func(o VLAN) bool { return o.Sentinel == v.Sentinel && o.Iface == v.Iface && o.ID == v.ID }):
			return nil, invalid("VLAN %d is declared twice on %s", v.ID, v.Iface)
		}
		if v.Subnet.IsValid() {
			v.Subnet = v.Subnet.Masked()
		}
		out = append(out, v)
	}

	// Targets, once every VLAN is known: one naming a VLAN names one on
	// the same trunk.
	for i, v := range out {
		var err error
		if out[i].Must, err = checkTargets(v, v.Must, out); err != nil {
			return nil, err
		}
		if out[i].MustNot, err = checkTargets(v, v.MustNot, out); err != nil {
			return nil, err
		}
		for _, t := range out[i].Must {
			if slices.Contains(out[i].MustNot, t) {
				return nil, invalid("VLAN %d: %s can't be both reachable and not", v.ID, t)
			}
		}
	}

	slices.SortFunc(out, func(a, b VLAN) int {
		return cmp.Or(a.Sentinel.Compare(b.Sentinel), cmp.Compare(a.Iface, b.Iface), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func checkTargets(v VLAN, in []Target, all []VLAN) ([]Target, error) {
	if len(in) > maxTargets {
		return nil, invalid("VLAN %d: at most %d targets each way", v.ID, maxTargets)
	}
	var out []Target
	for _, t := range in {
		t.Host = strings.ToLower(strings.TrimSpace(t.Host))
		kinds := 0
		for _, set := range []bool{t.Host != "", t.VLAN != 0, t.Internet} {
			if set {
				kinds++
			}
		}
		switch {
		case kinds != 1:
			return nil, invalid("VLAN %d: a target is a host, another VLAN's gateway or the internet, one of them", v.ID)
		case t.Port < 0 || t.Port > 65535:
			return nil, invalid("VLAN %d: a port is from 1 to 65535", v.ID)
		case t.Internet && t.Port != 0:
			return nil, invalid("VLAN %d: the internet is tried as a whole, without a port", v.ID)
		case t.VLAN != 0 && !slices.ContainsFunc(all, func(o VLAN) bool { return o.Sentinel == v.Sentinel && o.Iface == v.Iface && o.ID == t.VLAN }):
			return nil, invalid("VLAN %d: vlan %d isn't declared on %s", v.ID, t.VLAN, v.Iface)
		case t.Host != "":
			if a, err := netip.ParseAddr(t.Host); err == nil {
				t.Host = a.String()
			} else if !hostName(t.Host) {
				return nil, invalid("VLAN %d: %q is not an address or a host name", v.ID, t.Host)
			}
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

// vlanKey is how a VLAN is named in a diff or a finding: "eth0 vlan 20".
func vlanKey(v VLAN) (uuid.UUID, string) {
	return v.Sentinel, fmt.Sprintf("%s vlan %d", v.Iface, v.ID)
}

func vlanFields(v VLAN) []field {
	var subnet, gw string
	if v.Subnet.IsValid() {
		subnet = v.Subnet.String()
	}
	if v.Gateway.IsValid() {
		gw = v.Gateway.String()
	}
	return []field{{"name", orNot(v.Name)}, {"subnet", orNot(subnet)}, {"gateway", orNot(gw)}}
}

func reachFields(v VLAN) []field {
	return []field{{"must reach", orNot(Targets(v.Must))}, {"must not reach", orNot(Targets(v.MustNot))}}
}

// Fields are a VLAN's fields as text, as the console shows a version.
func (v VLAN) Fields() []Field { return exported(append(vlanFields(v), reachFields(v)...)) }

// adoptVLANs drafts a VLAN for each adopted link on a VLAN subinterface
// (eth0.20, as Linux names them): the sentinel was on that VLAN, so the
// trunk carries it. Reachability can't be seen passively, so it is left
// for a person, or Claude, to declare.
func adoptVLANs(links []Link, notes *[]Finding) []VLAN {
	var out []VLAN
	for _, l := range links {
		parent, sub, ok := strings.Cut(l.Iface, ".")
		if !ok || l.VLAN == 0 || sub != strconv.Itoa(l.VLAN) {
			continue
		}
		v := VLAN{Sentinel: l.Sentinel, Iface: parent, ID: l.VLAN, Subnet: l.Subnet, Gateway: l.Gateway}
		out = append(out, v)
		_, key := vlanKey(v)
		*notes = append(*notes, Finding{Part: PartVLANs, Sentinel: l.Sentinel, Item: key, Seen: true,
			Says: "the sentinel had " + l.Iface + " up; what must and must not be reachable from it is yours to declare"})
	}
	return out
}
