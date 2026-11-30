package portlisten

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/bpf"
)

// Every frame here is invented, from the documentation ranges and the
// documentation MAC block 02:00:5e:00:53:xx.
var (
	switchMAC = mac("02:00:5e:00:53:01")
	serverMAC = mac("02:00:5e:00:53:02")
	ourMAC    = mac("02:00:5e:00:53:10")
	broadcast = mac("ff:ff:ff:ff:ff:ff")
)

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func ether(dst, src net.HardwareAddr, typ uint16, payload []byte) []byte {
	b := append([]byte{}, dst...)
	b = append(b, src...)
	b = binary.BigEndian.AppendUint16(b, typ)
	return append(b, payload...)
}

// bpdu is an 802.3 frame to the spanning-tree group: LLC, then a
// configuration or RST BPDU from bridge 8000.<switchMAC> to root
// 1000.<switchMAC>.
func bpdu(version, kind, flags byte) []byte {
	p := []byte{0x42, 0x42, 0x03, 0, 0, version, kind, flags}
	p = append(p, 0x10, 0x00)
	p = append(p, switchMAC...)
	p = append(p, 0, 0, 0, 4) // root path cost
	p = append(p, 0x80, 0x00)
	p = append(p, switchMAC...)
	p = append(p, 0x80, 0x07, 0, 0, 0x14, 0, 0x02, 0, 0x0f, 0)
	return ether(groupSTP, switchMAC, uint16(len(p)), p)
}

func tlv(typ int, v []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(typ<<9|len(v)))
	return append(b, v...)
}

func lldp(ttl int) []byte {
	var p []byte
	p = append(p, tlv(1, append([]byte{4}, switchMAC...))...)
	p = append(p, tlv(2, append([]byte{5}, "gi1/0/7"...))...)
	p = append(p, tlv(3, binary.BigEndian.AppendUint16(nil, uint16(ttl)))...)
	p = append(p, tlv(4, []byte("to a-hall\x00"))...)
	p = append(p, tlv(5, []byte("a-switch"))...)
	p = append(p, tlv(0, nil)...)
	return ether(groupLLDP, switchMAC, etherLLDP, p)
}

func ipv4UDP(src netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udp := binary.BigEndian.AppendUint16(nil, srcPort)
	udp = binary.BigEndian.AppendUint16(udp, dstPort)
	udp = binary.BigEndian.AppendUint16(udp, uint16(8+len(payload)))
	udp = append(udp, 0, 0)
	udp = append(udp, payload...)

	ip := []byte{0x45, 0}
	ip = binary.BigEndian.AppendUint16(ip, uint16(20+len(udp)))
	ip = append(ip, 0, 0, 0, 0, 64, 17, 0, 0)
	ip = append(ip, src.AsSlice()...)
	ip = append(ip, 255, 255, 255, 255)
	return ether(broadcast, serverMAC, etherIPv4, append(ip, udp...))
}

func offer(t *testing.T, server netip.Addr, typ dhcpv4.MessageType) []byte {
	t.Helper()
	m, err := dhcpv4.New(
		dhcpv4.WithReply(&dhcpv4.DHCPv4{OpCode: dhcpv4.OpcodeBootRequest, ClientHWAddr: ourMAC, HWType: 1}),
		dhcpv4.WithMessageType(typ),
		dhcpv4.WithServerIP(server.AsSlice()),
		dhcpv4.WithYourIP(net.IPv4(192, 0, 2, 50)),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server.AsSlice())),
		dhcpv4.WithRouter(net.IPv4(192, 0, 2, 1)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return ipv4UDP(server, 67, 68, m.ToBytes())
}

func ra() []byte {
	icmp := []byte{134, 0, 0, 0, 64, 0}
	icmp = binary.BigEndian.AppendUint16(icmp, 1800)
	icmp = append(icmp, make([]byte, 8)...)
	pi := []byte{3, 4, 64, 0xc0}
	pi = append(pi, make([]byte, 12)...)
	pi = append(pi, netip.MustParseAddr("2001:db8:1::").AsSlice()...)
	icmp = append(icmp, pi...)

	ip := []byte{0x60, 0, 0, 0}
	ip = binary.BigEndian.AppendUint16(ip, uint16(len(icmp)))
	ip = append(ip, 58, 255)
	ip = append(ip, netip.MustParseAddr("fe80::1").AsSlice()...)
	ip = append(ip, netip.MustParseAddr("ff02::1").AsSlice()...)
	return ether(mac("33:33:00:00:00:01"), switchMAC, etherIPv6, append(ip, icmp...))
}

func TestParse(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")

	t.Run("rstp", func(t *testing.T) {
		f, ok := Parse(bpdu(2, 0x02, 0x01))
		if !ok || f.BPDU == nil {
			t.Fatalf("not read: %+v", f)
		}
		want := BPDU{Proto: "rstp", Root: "1000.02005e005301", Bridge: "8000.02005e005301", TC: true}
		if *f.BPDU != want || f.From != switchMAC.String() {
			t.Errorf("got %+v from %s, want %+v", *f.BPDU, f.From, want)
		}
	})
	t.Run("a topology change notification", func(t *testing.T) {
		b := ether(groupSTP, switchMAC, 7, []byte{0x42, 0x42, 0x03, 0, 0, 0, 0x80})
		f, ok := Parse(b)
		if !ok || !f.BPDU.TC || f.BPDU.Root != "" {
			t.Fatalf("got %+v", f.BPDU)
		}
	})
	t.Run("lldp", func(t *testing.T) {
		f, ok := Parse(lldp(120))
		if !ok {
			t.Fatal("not read")
		}
		want := LLDP{Chassis: switchMAC.String(), Port: "gi1/0/7", Name: "a-switch", PortDesc: "to a-hall", TTL: 120}
		if *f.LLDP != want {
			t.Errorf("got %+v, want %+v", *f.LLDP, want)
		}
	})
	t.Run("a dhcp offer", func(t *testing.T) {
		f, ok := Parse(offer(t, gw, dhcpv4.MessageTypeOffer))
		if !ok {
			t.Fatal("not read")
		}
		want := DHCP{Type: "offer", Server: gw, Offered: netip.MustParseAddr("192.0.2.50"), Router: gw}
		if *f.DHCP != want {
			t.Errorf("got %+v, want %+v", *f.DHCP, want)
		}
	})
	t.Run("a router advertisement", func(t *testing.T) {
		f, ok := Parse(ra())
		if !ok {
			t.Fatal("not read")
		}
		if f.RA.Router.String() != "fe80::1" || f.RA.Lifetime != 1800 || len(f.RA.Prefixes) != 1 || f.RA.Prefixes[0].String() != "2001:db8:1::/64" {
			t.Errorf("got %+v", *f.RA)
		}
	})

	// Anything short, cut off or of another kind is refused, not guessed.
	bad := map[string][]byte{
		"short":            {1, 2, 3},
		"a cut bpdu":       bpdu(0, 0, 0)[:30],
		"a cut lldp":       lldp(120)[:20],
		"a client request": ipv4UDP(gw, 68, 67, make([]byte, 300)),
		"arp":              ether(broadcast, serverMAC, 0x0806, make([]byte, 28)),
		"not bootp":        ipv4UDP(gw, 67, 68, []byte("hello")),
	}
	for name, b := range bad {
		if f, ok := Parse(b); ok {
			t.Errorf("%s: read as %+v", name, f)
		}
	}
}

// TestFilter runs the kernel's filter in Go's BPF machine: what Parse
// reads gets through, and ordinary traffic doesn't.
func TestFilter(t *testing.T) {
	vm, err := bpf.NewVM(filter())
	if err != nil {
		t.Fatal(err)
	}
	gw := netip.MustParseAddr("192.0.2.1")
	pvst := func() []byte {
		b := bpdu(0, 0, 0)
		p := append([]byte{0xaa, 0xaa, 0x03, 0, 0, 0x0c, 0x01, 0x0b}, b[17:]...)
		return ether(groupPVST, switchMAC, uint16(len(p)), p)
	}()

	pass := map[string][]byte{
		"stp":   bpdu(0, 0, 0),
		"pvst+": pvst,
		"lldp":  lldp(120),
		"dhcp":  offer(t, gw, dhcpv4.MessageTypeOffer),
		"ra":    ra(),
	}
	for name, b := range pass {
		if n, err := vm.Run(b); err != nil || n == 0 {
			t.Errorf("%s was dropped (%d, %v)", name, n, err)
		}
		if _, ok := Parse(b); !ok {
			t.Errorf("%s passed the filter, but Parse can't read it", name)
		}
	}

	dns := ipv4UDP(gw, 53, 40000, make([]byte, 40))
	frag := offer(t, gw, dhcpv4.MessageTypeOffer)
	frag[14+7] = 8 // a later fragment's offset
	drop := map[string][]byte{
		"dns":            dns,
		"a fragment":     frag,
		"arp":            ether(broadcast, serverMAC, 0x0806, make([]byte, 28)),
		"other 802.3":    ether(mac("01:80:c2:00:00:02"), switchMAC, 40, make([]byte, 40)),
		"an icmpv6 echo": func() []byte { b := ra(); b[54] = 128; return b }(),
	}
	for name, b := range drop {
		if n, err := vm.Run(b); err != nil || n != 0 {
			t.Errorf("%s got through (%d, %v)", name, n, err)
		}
	}
}

// TestTheKernelsFilterAssembles checks the program Listen attaches, VLAN
// check included, is one the assembler takes.
func TestTheKernelsFilterAssembles(t *testing.T) {
	if _, err := bpf.Assemble(append(vlanFirst(), filter()...)); err != nil {
		t.Fatal(err)
	}
}
