package netprobe

import (
	"context"
	"net"
	"net/http"
	"syscall"
)

// Binding a probe to one interface. A probe run with OnInterface's context
// sends and receives on that interface only (SO_BINDTODEVICE on Linux,
// which needs CAP_NET_RAW), whatever the routing table prefers: how a
// sentinel tests a connection other than the one it reaches belfry over.

type ifaceKey struct{}

// OnInterface returns ctx with probes bound to iface.
func OnInterface(ctx context.Context, iface string) context.Context {
	return context.WithValue(ctx, ifaceKey{}, iface)
}

// boundTo is the interface ctx binds probes to, "" for none.
func boundTo(ctx context.Context) string {
	iface, _ := ctx.Value(ifaceKey{}).(string)
	return iface
}

// dialer is a dialer bound as ctx says.
func dialer(ctx context.Context) *net.Dialer {
	d := &net.Dialer{}
	if iface := boundTo(ctx); iface != "" {
		d.Control = bindControl(iface)
	}
	return d
}

// BoundClient is an HTTP client for HTTP probes over iface: no proxy, and
// a fresh connection every time, as Prober's own.
func BoundClient(iface string) *http.Client {
	d := &net.Dialer{Control: bindControl(iface)}
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: d.DialContext}}
}

// bindControl binds a socket to iface before it connects.
func bindControl(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = bindToDevice(fd, iface) }); cerr != nil {
			return cerr
		}
		return err
	}
}
