//go:build linux

package portlisten

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Listen hears iface until ctx ends, calling heard with each frame Parse
// understands, from one goroutine. It needs CAP_NET_RAW, and returns an
// error when the socket can't be opened or stops reading; nil when ctx
// ends.
func Listen(ctx context.Context, iface string, heard func(Frame)) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("finding %s: %w", iface, err)
	}

	prog, err := bpf.Assemble(append(vlanFirst(), filter()...))
	if err != nil {
		return fmt.Errorf("assembling the port filter: %w", err)
	}
	filters := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		filters[i] = unix.SockFilter{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}

	// ETH_P_ALL in network byte order: every protocol, so the filter
	// decides, not the socket.
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening a packet socket (the service needs CAP_NET_RAW): %w", err)
	}
	defer unix.Close(fd)

	// The socket was opened for no protocol, so it receives nothing until
	// it is bound; the filter is attached first, so nothing unfiltered is
	// ever queued on it.
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}); err != nil {
		return fmt.Errorf("attaching the port filter: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: ifi.Index}); err != nil {
		return fmt.Errorf("binding to %s: %w", iface, err)
	}
	for _, g := range groups {
		mreq := unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_MULTICAST, Alen: uint16(len(g))}
		copy(mreq.Address[:], g)
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			return fmt.Errorf("joining %s on %s: %w", g, iface, err)
		}
	}

	// A read waits a second at most, so ctx is checked that often.
	tv := unix.NsecToTimeval(time.Second.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("setting the socket's timeout: %w", err)
	}

	buf := make([]byte, snap)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENETDOWN):
			// The interface went down; it may come back.
			time.Sleep(time.Second)
			continue
		case err != nil:
			return fmt.Errorf("reading %s: %w", iface, err)
		}
		// What this machine sends passes through the socket too.
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if f, ok := Parse(buf[:n]); ok {
			heard(f)
		}
	}
	return nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
