//go:build !linux

package portlisten

import "context"

// Listen reports ErrUnsupported: only Linux listens on a port so far, and
// docs/13 leaves Windows sentinels without it.
func Listen(ctx context.Context, iface string, heard func(Frame)) error {
	return ErrUnsupported
}
