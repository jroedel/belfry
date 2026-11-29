package netconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/jsimonetti/rtnetlink/v2"
	"golang.org/x/sys/unix"
)

// Apply puts addr on iface, and a default route through gw on it (when gw
// is valid), both at metric. undo takes off what it put on; call it once,
// whatever happens.
func Apply(iface string, addr netip.Prefix, gw netip.Addr, metric uint32) (undo func() error, err error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	if !addr.Addr().Is4() || (gw.IsValid() && !gw.Is4()) {
		return nil, errors.New("only IPv4 so far")
	}

	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		return nil, fmt.Errorf("opening rtnetlink: %w", err)
	}

	am := &rtnetlink.AddressMessage{
		Family: unix.AF_INET, PrefixLength: uint8(addr.Bits()), Scope: unix.RT_SCOPE_UNIVERSE, Index: uint32(ifi.Index),
		Attributes: &rtnetlink.AddressAttributes{
			Address: addr.Addr().AsSlice(), Local: addr.Addr().AsSlice(), Priority: metric,
			Broadcast: broadcast(addr),
		},
	}
	if err := conn.Address.New(am); err != nil {
		conn.Close()
		return nil, fmt.Errorf("putting %s on %s: %w", addr, iface, err)
	}

	var rm *rtnetlink.RouteMessage
	if gw.IsValid() {
		rm = &rtnetlink.RouteMessage{
			Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_STATIC, Scope: unix.RT_SCOPE_UNIVERSE,
			Type:       unix.RTN_UNICAST,
			Attributes: rtnetlink.RouteAttributes{Gateway: gw.AsSlice(), OutIface: uint32(ifi.Index), Priority: metric},
		}
		if err := conn.Route.Add(rm); err != nil {
			conn.Address.Delete(am)
			conn.Close()
			return nil, fmt.Errorf("a route through %s on %s: %w", gw, iface, err)
		}
	}

	return func() error {
		defer conn.Close()
		var errs []error
		if rm != nil {
			if err := conn.Route.Delete(rm); err != nil {
				errs = append(errs, fmt.Errorf("taking the route off %s: %w", iface, err))
			}
		}
		if err := conn.Address.Delete(am); err != nil {
			errs = append(errs, fmt.Errorf("taking %s off %s: %w", addr, iface, err))
		}
		return errors.Join(errs...)
	}, nil
}

// broadcast is addr's subnet's broadcast address.
func broadcast(addr netip.Prefix) net.IP {
	ip := addr.Addr().As4()
	mask := net.CIDRMask(addr.Bits(), 32)
	for i := range ip {
		ip[i] |= ^mask[i]
	}
	return net.IP(ip[:])
}
