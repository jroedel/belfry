//go:build !linux

package netconf

import "net/netip"

// Apply reports ErrUnsupported.
func Apply(iface string, addr netip.Prefix, gw netip.Addr, metric uint32) (undo func() error, err error) {
	return nil, ErrUnsupported
}

// AddVLAN reports ErrUnsupported.
func AddVLAN(parent string, id int) (name string, undo func() error, err error) {
	return "", nil, ErrUnsupported
}
