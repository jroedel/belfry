// Package netconf puts an address and a default route on one interface,
// and takes them off again, without disturbing how the rest of the
// machine reaches the network. It also makes and deletes the VLAN
// subinterfaces such an interface can be.
//
// Both go in at a high metric. The address's own subnet route and the
// default route then lose to the machine's routes whenever both could
// carry a packet, so the machine's traffic goes on as before; only a
// socket bound to the interface (SO_BINDTODEVICE) uses them. That is what
// a test over one interface needs while the machine stays reachable over
// another.
//
// Linux uses rtnetlink (github.com/jsimonetti/rtnetlink), which needs
// CAP_NET_ADMIN. Elsewhere Apply reports ErrUnsupported.
//
// This is a foundation leaf: it knows interfaces, not sentinels.
package netconf

import "errors"

// ErrUnsupported means this system can't be configured here.
var ErrUnsupported = errors.New("configuring an interface is built for Linux only so far")

// TestMetric is the metric for routes that must never be the machine's
// own choice: far above what DHCP clients and NetworkManager use (up to
// 600 for Wi-Fi).
const TestMetric = 4000

// AllMetric is the metric for a default route that must win over every
// other: below what DHCP clients and NetworkManager use (100 and up), so
// all of the machine's traffic takes it.
const AllMetric = 10
