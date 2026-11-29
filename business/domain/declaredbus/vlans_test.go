package declaredbus_test

import (
	"encoding/json/v2"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/jroedel/belfry/business/domain/declaredbus"
)

// A target reads as a person writes it, and writes back the same way.
func TestTargetsReadAndWrite(t *testing.T) {
	for in, want := range map[string]declaredbus.Target{
		"192.0.2.1":               {Host: "192.0.2.1"},
		" 192.0.2.1:443 ":         {Host: "192.0.2.1", Port: 443},
		"[2001:db8::1]:22":        {Host: "2001:db8::1", Port: 22},
		"2001:db8::1":             {Host: "2001:db8::1"},
		"Printer.Example.org:631": {Host: "printer.example.org", Port: 631},
		"vlan 10":                 {VLAN: 10},
		"vlan10:22":               {VLAN: 10, Port: 22},
		"vlanserver.example.org":  {Host: "vlanserver.example.org"},
		"Internet":                {Internet: true},
		"the internet":            {Internet: true},
	} {
		got, err := declaredbus.ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
			continue
		}
		if back, err := declaredbus.ParseTarget(got.String()); err != nil || back != got {
			t.Errorf("%q writes as %q, which reads as %+v, %v", in, got.String(), back, err)
		}
	}
	for _, bad := range []string{"", "192.0.2.1:0", "192.0.2.1:70000", "vlan 5000", "-bad-.example.org", "under_score.example.org", "a b"} {
		if got, err := declaredbus.ParseTarget(bad); !errors.Is(err, declaredbus.ErrInvalid) {
			t.Errorf("ParseTarget(%q) = %+v, %v; want it refused", bad, got, err)
		}
	}
	ts, err := declaredbus.ParseTargets("vlan 10, 192.0.2.53:53\ninternet;")
	if err != nil || declaredbus.Targets(ts) != "vlan 10, 192.0.2.53:53, internet" {
		t.Errorf("ParseTargets = %v, %v", declaredbus.Targets(ts), err)
	}
}

func trunk(id int, name string, must, mustNot string) declaredbus.VLAN {
	m, _ := declaredbus.ParseTargets(must)
	n, _ := declaredbus.ParseTargets(mustNot)
	return declaredbus.VLAN{Sentinel: office, Iface: "eth0", ID: id, Name: name, Must: m, MustNot: n}
}

// VLANs are checked, sorted and de-duplicated; a target naming a VLAN
// names one on the same trunk; nothing is both reachable and not.
func TestCheckVLANs(t *testing.T) {
	staff := trunk(20, "  staff  room ", "internet, 192.0.2.53:53, internet", "vlan 30")
	staff.Subnet, staff.Gateway = netip.MustParsePrefix("198.51.100.9/24"), netip.MustParseAddr("198.51.100.1")
	d, err := declaredbus.Check(declaredbus.Doc{VLANs: []declaredbus.VLAN{trunk(30, "guests", "internet", "vlan 20, 192.0.2.10:445"), staff}}, ours)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.VLANs) != 2 || d.VLANs[0].ID != 20 || d.VLANs[0].Name != "staff room" || d.VLANs[0].Subnet.String() != "198.51.100.0/24" ||
		declaredbus.Targets(d.VLANs[0].Must) != "internet, 192.0.2.53:53" {
		t.Errorf("checked = %+v", d.VLANs)
	}

	// Stored and read back, a version still says the same.
	b, _ := json.Marshal(d)
	var back declaredbus.Doc
	if err := json.Unmarshal(b, &back); err != nil || declaredbus.Targets(back.VLANs[1].MustNot) != "vlan 20, 192.0.2.10:445" {
		t.Errorf("round trip = %s, %v", b, err)
	}

	for name, v := range map[string]declaredbus.VLAN{
		"an id out of range":           trunk(4095, "", "", ""),
		"no trunk interface":           {Sentinel: hall, Iface: "", ID: 10},
		"a VLAN not on the trunk":      trunk(20, "", "vlan 99", ""),
		"reachable and not":            trunk(20, "", "internet", "internet"),
		"the internet with a port":     {Sentinel: office, Iface: "eth0", ID: 20, Must: []declaredbus.Target{{Internet: true, Port: 443}}},
		"two kinds in one target":      {Sentinel: office, Iface: "eth0", ID: 20, Must: []declaredbus.Target{{Host: "192.0.2.1", VLAN: 20}}},
		"a gateway outside its subnet": {Sentinel: office, Iface: "eth0", ID: 20, Subnet: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("198.51.100.1")},
		"a name that is too long":      trunk(20, strings.Repeat("x", 33), "", ""),
	} {
		if _, err := declaredbus.Check(declaredbus.Doc{VLANs: []declaredbus.VLAN{v}}, ours); !errors.Is(err, declaredbus.ErrInvalid) {
			t.Errorf("%s: %v; want it refused", name, err)
		}
	}
	if _, err := declaredbus.Check(declaredbus.Doc{VLANs: []declaredbus.VLAN{trunk(20, "", "", ""), trunk(20, "", "", "")}}, ours); !errors.Is(err, declaredbus.ErrInvalid) {
		t.Errorf("a VLAN twice: %v", err)
	}
}

// A diff names a VLAN by its trunk and id, with its own fields under
// vlans and what it may reach under reachability.
func TestDiffVLANs(t *testing.T) {
	a, _ := declaredbus.Check(declaredbus.Doc{VLANs: []declaredbus.VLAN{trunk(20, "staff", "internet", ""), trunk(30, "guests", "", "")}}, ours)
	b, _ := declaredbus.Check(declaredbus.Doc{VLANs: []declaredbus.VLAN{trunk(20, "staff", "internet", "vlan 40"), trunk(40, "cameras", "", "internet")}}, ours)
	var got []string
	for _, c := range declaredbus.Diff(a, b) {
		got = append(got, c.Part.String()+" "+c.Item+" "+c.Field+": "+c.From+" → "+c.To)
	}
	want := []string{
		"vlans eth0 vlan 40 :  → name cameras",
		"vlans eth0 vlan 30 : name guests → ",
		"reachability eth0 vlan 20 must not reach: not declared → vlan 40",
		"reachability eth0 vlan 40 :  → must not reach internet",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("diff =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
