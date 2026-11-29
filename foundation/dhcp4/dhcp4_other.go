//go:build !linux

package dhcp4

import "context"

// Get reports ErrUnsupported: no DHCP client is built for this system.
func Get(ctx context.Context, iface string) (Lease, error) { return Lease{}, ErrUnsupported }

// Release does nothing; there was no lease.
func Release(iface string, l Lease) error { return nil }
