// Package dhcp4 gets an IPv4 address for one interface by DHCP, as any
// client joining a network does, and gives it back.
//
// Linux uses github.com/insomniacslk/dhcp's nclient4, which sends and
// receives on a raw packet socket bound to the interface (CAP_NET_RAW),
// so it works before the interface has an address and needs no other
// DHCP client on the machine. Elsewhere Get reports ErrUnsupported.
//
// Getting a lease doesn't put the address on the interface; that is the
// caller's, with foundation/netconf.
//
// This is a foundation leaf: it knows DHCP, not sentinels.
package dhcp4

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// ErrUnsupported means this system has no DHCP client here.
var ErrUnsupported = errors.New("getting an address by DHCP is built for Linux only so far")

// Timeout is how long Get waits for a lease when its context has no
// deadline.
const Timeout = 15 * time.Second

// Lease is an address a DHCP server handed out.
type Lease struct {
	// Addr is the address, with the length of its subnet.
	Addr netip.Prefix
	// Router is the first router the server named, invalid when it named
	// none.
	Router netip.Addr
	// DNS is the resolvers it named.
	DNS []netip.Addr
	// Server is the server that handed it out.
	Server netip.Addr
	// Time is how long the lease lasts.
	Time time.Duration

	// Offered and Acked are when the offer and the acknowledgement came,
	// for how long each step took.
	Offered, Acked time.Time

	ack *dhcpv4.DHCPv4
}

// fromACK reads a lease from a server's acknowledgement.
func fromACK(ack *dhcpv4.DHCPv4) (Lease, error) {
	ip, ok := netip.AddrFromSlice(ack.YourIPAddr.To4())
	if !ok || !ip.IsValid() || ip.IsUnspecified() {
		return Lease{}, fmt.Errorf("the server's answer gave no address")
	}
	bits := 32
	if mask := ack.SubnetMask(); mask != nil {
		if ones, size := mask.Size(); size == 32 {
			bits = ones
		}
	}
	l := Lease{Addr: netip.PrefixFrom(ip, bits), Time: ack.IPAddressLeaseTime(0), ack: ack}
	if routers := ack.Router(); len(routers) > 0 {
		l.Router = addr(routers[0])
	}
	for _, d := range ack.DNS() {
		if a := addr(d); a.IsValid() {
			l.DNS = append(l.DNS, a)
		}
	}
	l.Server = addr(ack.ServerIdentifier())
	return l, nil
}

func addr(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip.To4())
	return a
}
