// Package netinfo reads what this machine's network setup says: the
// default gateway, and the DNS servers it was given. It reads; it never
// changes anything.
//
// Linux is implemented. Elsewhere each call returns errors.ErrUnsupported,
// so a caller reports the ability as missing rather than guessing.
package netinfo

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
)

// Route is the default route.
type Route struct {
	Gateway netip.Addr
	Iface   string
}

// parseRoutes reads /proc/net/route's table and returns its default route:
// destination 0.0.0.0, flags up and gateway, the lowest metric.
func parseRoutes(r io.Reader) (Route, error) {
	const up, gateway = 0x1, 0x2

	sc := bufio.NewScanner(r)
	sc.Scan() // the header

	var (
		best   Route
		metric = -1
	)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 7 || f[1] != "00000000" {
			continue
		}

		var flags, m int
		if _, err := fmt.Sscanf(f[3]+" "+f[6], "%x %d", &flags, &m); err != nil || flags&(up|gateway) != up|gateway {
			continue
		}

		raw, err := hex.DecodeString(f[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		// The kernel writes the address in the host's byte order, which
		// is little-endian on every machine a sentinel runs on.
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], binary.LittleEndian.Uint32(raw))

		if metric == -1 || m < metric {
			best, metric = Route{Gateway: netip.AddrFrom4(a), Iface: f[0]}, m
		}
	}
	if err := sc.Err(); err != nil {
		return Route{}, err
	}
	if metric == -1 {
		return Route{}, ErrNoRoute
	}
	return best, nil
}

// ErrNoRoute is a machine with no default route: not connected, or not
// yet.
var ErrNoRoute = fmt.Errorf("there is no default route")

// parseResolvConf returns resolv.conf's name servers, each as host:53.
func parseResolvConf(r io.Reader) ([]string, error) {
	var out []string

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		out = append(out, net.JoinHostPort(a.String(), "53"))
	}
	return out, sc.Err()
}

// isStub is systemd-resolved's local stub, which answers from the real
// servers rather than being one.
func isStub(servers []string) bool {
	return len(servers) == 1 && strings.HasPrefix(servers[0], "127.0.0.53:")
}
