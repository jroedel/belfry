package netprobe

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// ErrNoICMP is a system that lets this process send no ICMP echo: neither
// an unprivileged ping socket nor a raw one. On Linux the first needs the
// process's group in net.ipv4.ping_group_range, the second CAP_NET_RAW.
var ErrNoICMP = errors.New("this process may not send ICMP echo requests")

// ErrUnreachable means a router or the host answered the echo with
// "destination unreachable". Only a raw socket hears that answer; a ping
// socket hears nothing, and times out.
var ErrUnreachable = errors.New("destination unreachable")

// Ping sends one ICMP echo request to addr and returns how long the reply
// took.
func Ping(ctx context.Context, addr netip.Addr) (time.Duration, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()

	addr = addr.Unmap()
	v4 := addr.Is4()

	conn, privileged, err := listenICMP(ctx, v4)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	var (
		typ   icmp.Type = ipv4.ICMPTypeEcho
		reply icmp.Type = ipv4.ICMPTypeEchoReply
		proto           = 1
	)
	if !v4 {
		typ, reply, proto = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, 58
	}

	// An unprivileged socket has the kernel choose the id, and matches
	// replies to it; a raw one sees every reply, so its own id and sequence
	// pick out this one.
	id, seq := int(rand.Uint32()&0xffff), int(rand.Uint32()&0xffff)
	msg, err := (&icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("belfry")}}).Marshal(nil)
	if err != nil {
		return 0, err
	}

	var dst net.Addr = &net.UDPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	if privileged {
		dst = &net.IPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	}

	start := time.Now()
	if _, err := conn.WriteTo(msg, dst); err != nil {
		return 0, err
	}

	buf := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		m, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		if privileged && isUnreachable(m.Type) && aboutOurs(m, v4, id, seq) {
			return 0, ErrUnreachable
		}
		if m.Type != reply {
			continue
		}
		echo, ok := m.Body.(*icmp.Echo)
		if !ok || echo.Seq != seq || (privileged && echo.ID != id) {
			continue
		}
		return time.Since(start), nil
	}
}

// listenICMP opens an unprivileged ping socket where it may, and a raw one
// otherwise. A ping bound to an interface (OnInterface) always uses a raw
// one, since only a socket made with its options set can be bound before
// use, which icmp.ListenPacket's ping socket isn't.
func listenICMP(ctx context.Context, v4 bool) (net.PacketConn, bool, error) {
	unprivileged, raw, all := "udp6", "ip6:ipv6-icmp", "::"
	if v4 {
		unprivileged, raw, all = "udp4", "ip4:icmp", "0.0.0.0"
	}

	if iface := boundTo(ctx); iface != "" {
		lc := net.ListenConfig{Control: bindControl(iface)}
		c, err := lc.ListenPacket(ctx, raw, all)
		if err != nil {
			return nil, false, fmt.Errorf("%w on %s: %v", ErrNoICMP, iface, err)
		}
		return c, true, nil
	}

	if c, err := icmp.ListenPacket(unprivileged, all); err == nil {
		return c, false, nil
	}
	c, err := icmp.ListenPacket(raw, all)
	if errors.Is(err, os.ErrPermission) {
		return nil, false, ErrNoICMP
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrNoICMP, err)
	}
	return c, true, nil
}

func isUnreachable(t icmp.Type) bool {
	return t == ipv4.ICMPTypeDestinationUnreachable || t == ipv6.ICMPTypeDestinationUnreachable
}

// aboutOurs reports whether an ICMP error quotes this echo: its body holds
// the start of the packet it is about, whose ICMP header has the echo's id
// and sequence number.
func aboutOurs(m *icmp.Message, v4 bool, id, seq int) bool {
	du, ok := m.Body.(*icmp.DstUnreach)
	if !ok {
		return false
	}
	b := du.Data
	header := 40
	if v4 {
		if len(b) < 1 {
			return false
		}
		header = int(b[0]&0x0f) * 4
	}
	if len(b) < header+8 {
		return false
	}
	echo := b[header:]
	return int(echo[4])<<8|int(echo[5]) == id && int(echo[6])<<8|int(echo[7]) == seq
}
