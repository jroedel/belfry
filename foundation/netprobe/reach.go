package netprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// Reach is what one try to reach a host found.
type Reach string

// The three answers a try can have. Unreachable is an answer that said
// no: a TCP reset, or an ICMP error from a router or the host. Filtered is
// no answer at all within the timeout, which is what a firewall that drops
// does. Keeping the two apart shows where the blocking happened.
const (
	Reachable   Reach = "reachable"
	Unreachable Reach = "unreachable"
	Filtered    Reach = "filtered"
)

// TryTCP connects to addr (host:port) and closes the connection at once.
// An error is returned only when the try couldn't be made at all.
func TryTCP(ctx context.Context, addr string) (Reach, time.Duration, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	start := time.Now()
	c, err := dialer(ctx).DialContext(ctx, "tcp", addr)
	took := time.Since(start)
	if err == nil {
		c.Close()
		return Reachable, took, nil
	}
	r, err := classify(ctx, err)
	return r, took, err
}

// TryPing sends one ICMP echo to addr.
func TryPing(ctx context.Context, addr netip.Addr) (Reach, time.Duration, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	rtt, err := Ping(ctx, addr)
	switch {
	case err == nil:
		return Reachable, rtt, nil
	case errors.Is(err, ErrNoICMP):
		return "", 0, err
	case errors.Is(err, ErrUnreachable):
		return Unreachable, 0, nil
	}
	r, err := classify(ctx, err)
	return r, 0, err
}

func classify(ctx context.Context, err error) (Reach, error) {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		return Unreachable, nil
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout(), ctx.Err() != nil:
		return Filtered, nil
	}
	return "", err
}

// BoundResolver is a resolver that asks server, over iface alone: the
// resolver a host name is looked up with from inside one network.
func BoundResolver(iface string, server netip.Addr) *net.Resolver {
	d := &net.Dialer{Control: bindControl(iface)}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, netip.AddrPortFrom(server, 53).String())
		},
	}
}
