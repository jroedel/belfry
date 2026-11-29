package dhcp4

import (
	"context"
	"fmt"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
)

// Get asks for a lease on iface: discover, offer, request, acknowledge.
func Get(ctx context.Context, iface string) (Lease, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, Timeout)
		defer cancel()
	}

	c, err := nclient4.New(iface, nclient4.WithTimeout(5*time.Second), nclient4.WithRetry(2))
	if err != nil {
		return Lease{}, fmt.Errorf("a DHCP client on %s: %w", iface, err)
	}
	defer c.Close()

	offer, err := c.DiscoverOffer(ctx)
	if err != nil {
		return Lease{}, fmt.Errorf("no DHCP offer on %s: %w", iface, err)
	}
	offered := time.Now()
	lease, err := c.RequestFromOffer(ctx, offer)
	if err != nil {
		return Lease{}, fmt.Errorf("the DHCP server didn't confirm its offer on %s: %w", iface, err)
	}
	l, err := fromACK(lease.ACK)
	if err != nil {
		return Lease{}, err
	}
	l.Offered, l.Acked = offered, time.Now()
	return l, nil
}

// Release gives l back to its server, so its address is free at once.
func Release(iface string, l Lease) error {
	if l.ack == nil {
		return nil
	}
	c, err := nclient4.New(iface)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.Release(&nclient4.Lease{ACK: l.ack}, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(l.ack.ServerIdentifier())))
}
