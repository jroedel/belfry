package declaredbus

import (
	"testing"
	"uuid"
)

// A segmentation drift stays while its VLAN, or its VLAN's target, is
// still declared, and only then.
func TestSegDeclared(t *testing.T) {
	office := uuid.MustParse("01a00000-0000-7000-8000-00000000000b")
	doc := Doc{VLANs: []VLAN{{Sentinel: office, Iface: "eth0", ID: 30,
		Must: []Target{{Internet: true}}, MustNot: []Target{{Host: "printer.example.org", Port: 631}}}}}
	key := segKey(office, "eth0", 30)
	for _, c := range []struct {
		d    Drift
		want bool
	}{
		{Drift{Part: PartVLANs, Key: key, Field: "dhcp"}, true},
		{Drift{Part: PartVLANs, Key: segKey(office, "eth0", 20), Field: "dhcp"}, false},
		{Drift{Part: PartVLANs, Key: segKey(office, "eth1", 30), Field: "dhcp"}, false},
		{Drift{Part: PartReachability, Key: key + "/printer.example.org:631", Field: "must not reach"}, true},
		{Drift{Part: PartReachability, Key: key + "/printer.example.org:631", Field: "must reach"}, false},
		{Drift{Part: PartReachability, Key: key + "/internet", Field: "must reach"}, true},
		{Drift{Part: PartReachability, Key: key + "/vlan 20", Field: "must not reach"}, false},
		{Drift{Part: PartReachability, Key: "nonsense", Field: "must reach"}, false},
	} {
		if got := segDeclared(doc, c.d); got != c.want {
			t.Errorf("segDeclared(%s %s %s) = %v", c.d.Part, c.d.Key, c.d.Field, got)
		}
	}
	if EventType(PartVLANs) != "drift.vlan" || EventType(PartReachability) != "drift.reachability" {
		t.Errorf("event types = %s, %s; docs/07 names them drift.vlan and drift.reachability", EventType(PartVLANs), EventType(PartReachability))
	}
}
