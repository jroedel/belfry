package portlisten

import "golang.org/x/net/bpf"

// snap is how much of an accepted frame the kernel hands over: an LLDP
// announcement or a DHCP reply with every option fits, and a jumbo frame
// isn't cut short of what Parse reads.
const snap = 2048

// filter is the classic BPF program that keeps only what Parse reads, so
// the kernel drops everything else before it reaches this process:
//
//   - LLDP, by its EtherType;
//   - IPv4 UDP from port 67, the first fragment only: a DHCP server's reply;
//   - IPv6 ICMPv6 type 134 with no extension headers: a router
//     advertisement;
//   - an 802.3 frame (a length, not an EtherType) to the spanning-tree
//     group or to Cisco's PVST+ group.
//
// Listen puts a check for a VLAN tag in front of it on Linux, which the
// kernel answers from the frame's metadata (vlanFirst): Go's own BPF
// machine, which the tests run, doesn't know that extension.
func filter() []bpf.Instruction {
	var (
		accept = bpf.RetConstant{Val: snap}
		drop   = bpf.RetConstant{Val: 0}
	)
	// The jumps below are counted in instructions; each block's comment
	// names where its jumps land.
	return []bpf.Instruction{
		/* 0 */ bpf.LoadAbsolute{Off: 12, Size: 2},
		/* 1 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherLLDP, SkipTrue: 19}, // → 21 accept
		/* 2 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherIPv4, SkipTrue: 9}, // → 12 IPv4
		/* 3 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherIPv6, SkipTrue: 4}, // → 8 IPv6
		/* 4 */ bpf.JumpIf{Cond: bpf.JumpGreaterThan, Val: 1500, SkipTrue: 17}, // → 22 drop
		// An 802.3 frame: to 01:80:c2:00:00:00 or 01:00:0c:cc:cc:cd.
		/* 5 */ bpf.LoadAbsolute{Off: 0, Size: 4},
		/* 6 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0180c200, SkipTrue: 8}, // → 15 STP
		/* 7 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x01000ccc, SkipTrue: 9, SkipFalse: 14}, // → 17 PVST+, → 22 drop
		// IPv6: next header ICMPv6, type 134.
		/* 8 */ bpf.LoadAbsolute{Off: 20, Size: 1},
		/* 9 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 58, SkipFalse: 12}, // → 22 drop
		/* 10 */ bpf.LoadAbsolute{Off: 54, Size: 1},
		/* 11 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 134, SkipTrue: 9, SkipFalse: 10}, // → 21 accept, → 22 drop
		// IPv4: UDP, not a later fragment, source port 67.
		/* 12 */ bpf.LoadAbsolute{Off: 23, Size: 1},
		/* 13 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipFalse: 8}, // → 22 drop
		/* 14 */ bpf.Jump{Skip: 4}, // → 19 ports
		// STP: the rest of 01:80:c2:00:00:00.
		/* 15 */ bpf.LoadAbsolute{Off: 4, Size: 2},
		/* 16 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0000, SkipTrue: 4, SkipFalse: 5}, // → 21 accept, → 22 drop
		// PVST+: the rest of 01:00:0c:cc:cc:cd.
		/* 17 */ bpf.LoadAbsolute{Off: 4, Size: 2},
		/* 18 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0xcccd, SkipTrue: 2, SkipFalse: 3}, // → 21 accept, → 22 drop
		// Ports, for IPv4 UDP.
		/* 19 */ bpf.LoadAbsolute{Off: 20, Size: 2},
		/* 20 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 1, SkipFalse: 2}, // → 22 drop, → 23 port
		/* 21 */ accept,
		/* 22 */ drop,
		/* 23 */ bpf.LoadMemShift{Off: 14},
		/* 24 */ bpf.LoadIndirect{Off: 14, Size: 2},
		/* 25 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 67, SkipFalse: 1}, // → 26 accept, → 27 drop
		/* 26 */ accept,
		/* 27 */ drop,
	}
}

// vlanFirst drops a frame that arrived with a VLAN tag, before filter
// runs. On a trunk, or while a stance has a VLAN subinterface up, the
// kernel hands the parent interface tagged frames with the tag taken off
// into their metadata: without this, a DHCP server on another VLAN would
// look like a second one on this port.
func vlanFirst() []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtVLANTagPresent},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0, SkipTrue: 1},
		bpf.RetConstant{Val: 0},
	}
}
