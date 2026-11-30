// Package portlisten hears what arrives on a wired port without asking for
// anything: spanning-tree BPDUs, LLDP, the replies of DHCP servers and
// IPv6 router advertisements.
//
// Linux reads them from a packet socket bound to one interface, with a
// classic BPF filter so the kernel hands over only those frames and the
// rest of the traffic never reaches this process. It sends nothing, and
// it doesn't put the interface into promiscuous mode: it joins only the
// link-local multicast groups that bridges and LLDP send to, which a
// network card otherwise drops. Elsewhere Listen reports ErrUnsupported.
//
// Parse is plain Go and runs anywhere, so the parsers and the filter are
// tested with invented frames on every system.
//
// This is a foundation leaf: it knows Ethernet, not sentinels.
package portlisten

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// ErrUnsupported means this system can't listen on a port here.
var ErrUnsupported = errors.New("listening on a port is built for Linux only so far")

// Frame is one frame Parse understood. Exactly one of its parts is set.
type Frame struct {
	// From is the sender's MAC address.
	From string

	BPDU *BPDU
	LLDP *LLDP
	DHCP *DHCP
	RA   *RA
}

// BPDU is a spanning-tree bridge protocol data unit.
type BPDU struct {
	// Proto is stp, rstp, mstp or pvst+ (Cisco's, sent to its own group).
	Proto string
	// Root and Bridge are the root bridge and the sending bridge, as Linux
	// writes a bridge id: the priority in hex, a dot, the MAC without
	// separators ("8000.02005e005301"). Both are empty in a topology
	// change notification, which carries neither.
	Root, Bridge string
	// TC is the topology change flag, or a topology change notification.
	TC bool
}

// LLDP is a neighbour's LLDP announcement.
type LLDP struct {
	// Chassis and Port identify the neighbour and the port this frame
	// left by: a MAC address, an IP address, or text, as it sent them.
	Chassis, Port string
	// Name and PortDesc are its system name and port description, when it
	// sends them.
	Name, PortDesc string
	// TTL is how long the announcement holds, in seconds; 0 says the
	// neighbour is leaving.
	TTL int
}

// DHCP is a DHCP server's reply: an offer, an acknowledgement or a refusal,
// to anyone it reached.
type DHCP struct {
	// Type is offer, ack or nak.
	Type string
	// Server is the server's identifier (option 54), or the IPv4 source
	// address when it gave none.
	Server netip.Addr
	// Offered is the address offered or acknowledged; Router the first
	// router it named. Either is invalid when absent.
	Offered, Router netip.Addr
}

// RA is an IPv6 router advertisement.
type RA struct {
	// Router is the advertisement's source, a link-local address.
	Router netip.Addr
	// Lifetime is how long, in seconds, it offers to be a default router;
	// 0 says it isn't one.
	Lifetime int
	// Prefixes are the prefixes it announces.
	Prefixes []netip.Prefix
}

// The groups bridges and LLDP send to, which Listen joins: spanning tree
// (and LLDP to the nearest customer bridge), LLDP to the nearest bridge,
// and Cisco's PVST+.
var (
	groupSTP  = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}
	groupLLDP = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	groupPVST = net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd}
	groups    = []net.HardwareAddr{groupSTP, groupLLDP, groupPVST}
)

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	etherLLDP = 0x88cc
)

// Parse reads one Ethernet frame, as received with its header and without
// a VLAN tag, and reports false for anything it doesn't know or can't
// read. A frame from the network is anybody's: every length is checked.
func Parse(b []byte) (Frame, bool) {
	if len(b) < 14 {
		return Frame{}, false
	}
	f := Frame{From: net.HardwareAddr(b[6:12]).String()}
	dst := net.HardwareAddr(b[0:6])
	typ := binary.BigEndian.Uint16(b[12:14])

	switch {
	case typ == etherLLDP:
		f.LLDP = parseLLDP(b[14:])
		return f, f.LLDP != nil
	case typ == etherIPv4:
		f.DHCP = parseDHCP(b[14:])
		return f, f.DHCP != nil
	case typ == etherIPv6:
		f.RA = parseRA(b[14:])
		return f, f.RA != nil
	case typ > 1500:
		return Frame{}, false
	case dst.String() == groupSTP.String():
		// 802.3 with LLC: DSAP and SSAP 0x42, control 0x03.
		if len(b) < 17 || b[14] != 0x42 || b[15] != 0x42 || b[16] != 0x03 {
			return Frame{}, false
		}
		f.BPDU = parseBPDU(b[17:], false)
		return f, f.BPDU != nil
	case dst.String() == groupPVST.String():
		// LLC with SNAP: AA AA 03, Cisco's OUI 00 00 0C, protocol 0x010B.
		if len(b) < 22 || b[14] != 0xaa || b[15] != 0xaa || b[16] != 0x03 ||
			b[17] != 0 || b[18] != 0 || b[19] != 0x0c || b[20] != 0x01 || b[21] != 0x0b {
			return Frame{}, false
		}
		f.BPDU = parseBPDU(b[22:], true)
		return f, f.BPDU != nil
	}
	return Frame{}, false
}

func parseBPDU(b []byte, pvst bool) *BPDU {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 {
		return nil
	}
	version, kind := b[2], b[3]
	if kind == 0x80 {
		// A topology change notification: four bytes, nothing else.
		return &BPDU{Proto: "stp", TC: true}
	}
	if (kind != 0x00 && kind != 0x02) || len(b) < 35 {
		return nil
	}
	p := &BPDU{
		Proto:  map[byte]string{0: "stp", 2: "rstp", 3: "mstp"}[version],
		TC:     b[4]&0x01 != 0,
		Root:   bridgeID(b[5:13]),
		Bridge: bridgeID(b[17:25]),
	}
	switch {
	case pvst:
		p.Proto = "pvst+"
	case p.Proto == "":
		p.Proto = "stp"
	}
	return p
}

// bridgeID is an 8-byte bridge id as Linux writes it: "8000.02005e005301".
func bridgeID(b []byte) string {
	return fmt.Sprintf("%04x.%x", binary.BigEndian.Uint16(b[0:2]), b[2:8])
}

func parseLLDP(b []byte) *LLDP {
	var l LLDP
	var chassis, port, ttl bool
	for len(b) >= 2 {
		h := binary.BigEndian.Uint16(b[0:2])
		typ, n := int(h>>9), int(h&0x1ff)
		if len(b) < 2+n {
			return nil
		}
		v := b[2 : 2+n]
		b = b[2+n:]
		switch typ {
		case 0:
			b = nil
		case 1:
			l.Chassis, chassis = lldpID(v, 4), len(v) > 1
		case 2:
			l.Port, port = lldpID(v, 3), len(v) > 1
		case 3:
			if len(v) >= 2 {
				l.TTL, ttl = int(binary.BigEndian.Uint16(v)), true
			}
		case 4:
			l.PortDesc = text(v)
		case 5:
			l.Name = text(v)
		}
	}
	// The first three TLVs are mandatory; a frame without them is no
	// announcement.
	if !chassis || !port || !ttl {
		return nil
	}
	return &l
}

// lldpID reads a chassis or port id: its subtype, then the id. mac is the
// subtype that means a MAC address (4 for a chassis, 3 for a port);
// subtype 5 is a network address for both, family 1 IPv4 and 2 IPv6.
func lldpID(v []byte, mac byte) string {
	if len(v) < 2 {
		return ""
	}
	sub, id := v[0], v[1:]
	switch {
	case sub == mac && len(id) == 6:
		return net.HardwareAddr(id).String()
	case sub == 5 && len(id) >= 1:
		if a, ok := netip.AddrFromSlice(id[1:]); ok && (id[0] == 1 && a.Is4() || id[0] == 2 && a.Is6()) {
			return a.String()
		}
	}
	return text(id)
}

// maxText is how much of a name or description is kept: LLDP allows 255
// bytes, and a person reads far less.
const maxText = 128

// text is a string a neighbour sent, kept to what prints: anything else is
// dropped, and it is cut at maxText.
func text(v []byte) string {
	s := strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, string(v))
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText])
	}
	return s
}

func parseDHCP(b []byte) *DHCP {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != 17 {
		return nil
	}
	if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 || b[6]&0x20 != 0 {
		return nil // a fragment
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+8 {
		return nil
	}
	src, _ := netip.AddrFromSlice(b[12:16])
	udp := b[ihl:]
	if binary.BigEndian.Uint16(udp[0:2]) != 67 {
		return nil
	}
	m, err := dhcpv4.FromBytes(udp[8:])
	if err != nil || m.OpCode != dhcpv4.OpcodeBootReply {
		return nil
	}
	d := &DHCP{Server: src}
	switch m.MessageType() {
	case dhcpv4.MessageTypeOffer:
		d.Type = "offer"
	case dhcpv4.MessageTypeAck:
		d.Type = "ack"
	case dhcpv4.MessageTypeNak:
		d.Type = "nak"
	default:
		return nil
	}
	if a, ok := netip.AddrFromSlice(m.ServerIdentifier().To4()); ok && !a.IsUnspecified() {
		d.Server = a
	}
	if a, ok := netip.AddrFromSlice(m.YourIPAddr.To4()); ok && !a.IsUnspecified() {
		d.Offered = a
	}
	if rs := m.Router(); len(rs) > 0 {
		if a, ok := netip.AddrFromSlice(rs[0].To4()); ok {
			d.Router = a
		}
	}
	return d
}

func parseRA(b []byte) *RA {
	// An IPv6 header with ICMPv6 next, and nothing between: a router
	// advertisement carries no extension headers.
	if len(b) < 40+16 || b[0]>>4 != 6 || b[6] != 58 {
		return nil
	}
	icmp := b[40:]
	if icmp[0] != 134 || icmp[1] != 0 {
		return nil
	}
	src, _ := netip.AddrFromSlice(b[8:24])
	ra := &RA{Router: src, Lifetime: int(binary.BigEndian.Uint16(icmp[6:8]))}
	opts := icmp[16:]
	for len(opts) >= 8 {
		typ, n := opts[0], int(opts[1])*8
		if n == 0 || len(opts) < n {
			break
		}
		if typ == 3 && n == 32 {
			if a, ok := netip.AddrFromSlice(opts[16:32]); ok {
				if p, err := a.Prefix(int(opts[2])); err == nil {
					ra.Prefixes = append(ra.Prefixes, p)
				}
			}
		}
		opts = opts[n:]
	}
	return ra
}
