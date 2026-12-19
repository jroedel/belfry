package wifi

import (
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The scan asks for the zero-length wildcard SSID, not a one-byte NUL that
// brcmfmac takes as a network's name (belfry #75).
func TestAScanAsksForEveryNetwork(t *testing.T) {
	data, err := scanRequest(3)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := netlink.UnmarshalAttributes(data)
	if err != nil {
		t.Fatal(err)
	}
	var ifindex, ssids int
	for _, a := range attrs {
		switch a.Type & ^uint16(unix.NLA_F_NESTED) {
		case unix.NL80211_ATTR_IFINDEX:
			ifindex, _ = ifindexOf(data)
		case unix.NL80211_ATTR_SCAN_SSIDS:
			nested, err := netlink.UnmarshalAttributes(a.Data)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range nested {
				ssids++
				if len(n.Data) != 0 {
					t.Errorf("the scan asks for SSID %q; want the zero-length wildcard", n.Data)
				}
			}
		}
	}
	if ifindex != 3 || ssids != 1 {
		t.Errorf("interface %d and %d SSIDs; want 3 and 1", ifindex, ssids)
	}
}
