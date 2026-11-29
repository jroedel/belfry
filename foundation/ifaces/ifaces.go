// Package ifaces reads a machine's network interfaces: up, carrier, speed
// and duplex, MAC address, addresses, VLAN, and whether one is wireless.
//
// It reads Linux's /sys/class/net and /proc/net/vlan/config, and the
// standard library for addresses, so it needs no dependency. The roots are
// fields, so the tests read a folder of invented files instead. Elsewhere
// List reports ErrUnsupported.
//
// This is a foundation leaf: it knows interfaces, not sentinels.
package ifaces

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ErrUnsupported means this system has no /sys/class/net to read.
var ErrUnsupported = errors.New("reading network interfaces is built for Linux only so far")

// Info is one interface, now.
type Info struct {
	Name string
	MAC  string

	// Up is the administrative state; Carrier says a cable or an
	// association is there.
	Up, Carrier bool

	// SpeedMbps and Duplex are a wired link's, as the driver reports them;
	// 0 and "" when it reports none, as Wi-Fi drivers mostly don't.
	SpeedMbps int
	Duplex    string

	Wireless bool

	// VLAN is the 802.1Q id of a VLAN interface, or 0.
	VLAN int

	// Addrs are its addresses with their prefixes, IPv4 first.
	Addrs []string
}

// Reader reads interfaces from Sys (/sys/class/net) and Proc (/proc), with
// Addrs for the addresses.
type Reader struct {
	Sys, Proc string
	Addrs     func(name string) ([]string, error)
}

// System reads this machine.
func System() Reader {
	return Reader{Sys: "/sys/class/net", Proc: "/proc", Addrs: systemAddrs}
}

// List reads every interface.
func (r Reader) List() ([]Info, error) {
	entries, err := os.ReadDir(r.Sys)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, err
	}
	vlans := r.vlans()

	var out []Info
	for _, e := range entries {
		name := e.Name()
		dir := filepath.Join(r.Sys, name)
		info := Info{
			Name:     name,
			MAC:      read(dir, "address"),
			Up:       read(dir, "operstate") == "up" || flags(dir)&0x1 != 0,
			Carrier:  read(dir, "carrier") == "1",
			Duplex:   read(dir, "duplex"),
			Wireless: exists(dir, "wireless") || exists(dir, "phy80211"),
			VLAN:     vlans[name],
		}
		if n, err := strconv.Atoi(read(dir, "speed")); err == nil && n > 0 {
			info.SpeedMbps = n
		}
		if info.Duplex == "unknown" {
			info.Duplex = ""
		}
		if r.Addrs != nil {
			info.Addrs, _ = r.Addrs(name)
		}
		out = append(out, info)
	}
	return out, nil
}

// vlans reads /proc/net/vlan/config: "eth0.10 | 10 | eth0" a line, after
// two header lines.
func (r Reader) vlans() map[string]int {
	out := map[string]int{}
	b, err := os.ReadFile(filepath.Join(r.Proc, "net", "vlan", "config"))
	if err != nil {
		return out
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Split(line, "|")
		if len(f) != 3 {
			continue
		}
		if id, err := strconv.Atoi(strings.TrimSpace(f[1])); err == nil {
			out[strings.TrimSpace(f[0])] = id
		}
	}
	return out
}

// read is a sysfs attribute, trimmed; "" when it can't be read, which some
// drivers answer for speed and duplex while the link is down.
func read(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func flags(dir string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimPrefix(read(dir, "flags"), "0x"), 16, 64)
	return v
}

func exists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func systemAddrs(name string) ([]string, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, fmt.Errorf("reading %s's addresses: %w", name, err)
	}
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	// IPv4 first, then in order, so the same addresses read the same way.
	slices.SortStableFunc(out, func(a, b string) int {
		return boolInt(strings.Contains(a, ":")) - boolInt(strings.Contains(b, ":"))
	})
	return out, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
