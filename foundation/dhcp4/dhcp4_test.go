package dhcp4

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func TestALeaseIsReadFromTheAcknowledgement(t *testing.T) {
	ack, err := dhcpv4.New(
		dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
		dhcpv4.WithYourIP(net.ParseIP("192.0.2.41")),
		dhcpv4.WithNetmask(net.CIDRMask(24, 32)),
		dhcpv4.WithRouter(net.ParseIP("192.0.2.1")),
		dhcpv4.WithDNS(net.ParseIP("192.0.2.53"), net.ParseIP("198.51.100.53")),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("192.0.2.1"))),
		dhcpv4.WithLeaseTime(3600),
	)
	if err != nil {
		t.Fatal(err)
	}
	l, err := fromACK(ack)
	if err != nil {
		t.Fatal(err)
	}
	if l.Addr != netip.MustParsePrefix("192.0.2.41/24") || l.Router != netip.MustParseAddr("192.0.2.1") ||
		l.Server != netip.MustParseAddr("192.0.2.1") || l.Time != time.Hour ||
		!slices.Equal(l.DNS, []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("198.51.100.53")}) {
		t.Errorf("lease = %+v", l)
	}

	none, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeAck))
	if _, err := fromACK(none); err == nil {
		t.Error("an answer with no address made a lease")
	}
}
