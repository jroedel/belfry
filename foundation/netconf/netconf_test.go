//go:build linux

package netconf

import (
	"net/netip"
	"testing"
)

func TestBroadcast(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.41/24":   "192.0.2.255",
		"198.51.100.9/30": "198.51.100.11",
		"203.0.113.7/32":  "203.0.113.7",
	} {
		if got := broadcast(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("broadcast(%s) = %s; want %s", in, got, want)
		}
	}
}

func TestVLANName(t *testing.T) {
	for _, c := range []struct {
		parent string
		id     int
		want   string
	}{
		{"eth0", 20, "eth0.20"},
		{"end0", 4094, "end0.4094"},
		{"enx0011223344", 20, "vlan20.enx00112"},
	} {
		if got := VLANName(c.parent, c.id); got != c.want || len(got) > 15 {
			t.Errorf("VLANName(%q, %d) = %q; want %q", c.parent, c.id, got, c.want)
		}
	}
}
