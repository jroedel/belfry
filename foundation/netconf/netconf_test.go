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
