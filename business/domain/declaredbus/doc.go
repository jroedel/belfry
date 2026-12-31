package declaredbus

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
	"uuid"
)

// Doc is a site's declared state: what the site should look like from its
// sentinels' perspectives (docs/06). It is stored as JSON, one copy per
// approved version, so a field is added and never renamed: an old version
// must still read.
type Doc struct {
	Sentinels  []Placement `json:"sentinels,omitzero"`
	Links      []Link      `json:"links,omitzero"`
	Networks   []Network   `json:"networks,omitzero"`
	Neighbours []string    `json:"neighbours,omitzero"`
	Thresholds Thresholds  `json:"thresholds,omitzero"`

	// VLANs are the VLANs on sentinels' trunk ports, each with what must
	// and must not be reachable from it (vlans.go).
	VLANs []VLAN `json:"vlans,omitzero"`

	// Ports are what wired sentinel interfaces should hear on their ports
	// (ports.go).
	Ports []Port `json:"ports,omitzero"`
}

// Placement is where a sentinel is: "network cupboard, trunk port",
// "upstairs hall, Wi-Fi". It is for people, and nothing checks it.
type Placement struct {
	Sentinel uuid.UUID `json:"sentinel"`
	Place    string    `json:"place"`
}

// Link is what one sentinel interface should be attached to. A field left
// at its zero value is not declared, and raises no drift, except VLAN:
// 0 declares the interface untagged.
type Link struct {
	Sentinel uuid.UUID `json:"sentinel"`
	Iface    string    `json:"iface"`

	// SSID and Bands are for Wi-Fi: the network it should be joined to,
	// and the bands it may use ("2.4", "5", "6"; none means any).
	SSID  string   `json:"ssid,omitzero"`
	Bands []string `json:"bands,omitzero"`

	VLAN    int          `json:"vlan,omitzero"`
	Subnet  netip.Prefix `json:"subnet,omitzero"`
	Gateway netip.Addr   `json:"gateway,omitzero"`

	// SpeedMbps and Duplex are for wired links: the slowest speed that is
	// fine, and "full" or "half".
	SpeedMbps int    `json:"speed_mbps,omitzero"`
	Duplex    string `json:"duplex,omitzero"`
}

// Network is a network the site broadcasts, as a scan should hear it.
type Network struct {
	// SSID is the network's name; "" is a hidden network.
	SSID string `json:"ssid"`

	// Security is how it is joined, in the scan reader's words: open, owe,
	// wpa2-psk, wpa3-sae, wpa3-transition, wpa2-enterprise,
	// wpa3-enterprise-192 or other.
	Security string `json:"security"`

	// FT is fast roaming (802.11r) offered; PMF is required, capable or
	// off.
	FT  bool   `json:"ft,omitzero"`
	PMF string `json:"pmf"`

	// Bands it is heard on (none means any), and Channels it may use
	// (none means the access points choose).
	Bands    []string `json:"bands,omitzero"`
	Channels []int    `json:"channels,omitzero"`

	// HeardBy is the sentinels expected to hear it where they stand. None
	// means no expectation: the network is the site's and looks like this,
	// but not hearing it is no drift, since a scan can only say it wasn't
	// heard from one place, never that it isn't broadcast (#96).
	HeardBy []uuid.UUID `json:"heard_by,omitzero"`
}

// Thresholds is what counts as weak, slow or lossy at this site. Zero is
// belfry's default (DefaultThresholds), as an unset probe target is.
type Thresholds struct {
	// WeakDBm is the Wi-Fi signal below which a link is weak.
	WeakDBm int `json:"weak_dbm,omitzero"`

	// GatewayMS, DNSMS, DoTMS and HTTPMS are the round trip, in
	// milliseconds, above which a probe is slow.
	GatewayMS int `json:"gateway_ms,omitzero"`
	DNSMS     int `json:"dns_ms,omitzero"`
	DoTMS     int `json:"dot_ms,omitzero"`
	HTTPMS    int `json:"http_ms,omitzero"`

	// GatewayLossPct is the share of pings to the gateway, in percent,
	// above which the link is lossy.
	GatewayLossPct int `json:"gateway_loss_pct,omitzero"`
}

// DefaultThresholds is what a site uses where its declared state says
// nothing. −75 dBm is the weak signal docs/04 started with; the rest are
// generous enough that a healthy home or parish network never crosses
// them (docs/07 keeps "are the defaults right?" open until a site has
// tuned them).
var DefaultThresholds = Thresholds{
	WeakDBm:        -75,
	GatewayMS:      20,
	DNSMS:          150,
	DoTMS:          300,
	HTTPMS:         1000,
	GatewayLossPct: 5,
}

// Effective is t with belfry's defaults where it says nothing.
func (t Thresholds) Effective() Thresholds {
	d := DefaultThresholds
	return Thresholds{
		WeakDBm:        cmp.Or(t.WeakDBm, d.WeakDBm),
		GatewayMS:      cmp.Or(t.GatewayMS, d.GatewayMS),
		DNSMS:          cmp.Or(t.DNSMS, d.DNSMS),
		DoTMS:          cmp.Or(t.DoTMS, d.DoTMS),
		HTTPMS:         cmp.Or(t.HTTPMS, d.HTTPMS),
		GatewayLossPct: cmp.Or(t.GatewayLossPct, d.GatewayLossPct),
	}
}

// Limits on one document. A site is a house or a parish: these are far
// above any real one, and keep a mistaken paste from making a document no
// one can review.
const (
	maxLinks      = 64
	maxNetworks   = 64
	maxNeighbours = 256
	maxPlace      = 200
	maxSSID       = 32
	maxIface      = 32
)

// Securities are the scan reader's words for how a network is joined
// (foundation/wifi.Classify).
var Securities = []string{"open", "owe", "wpa2-psk", "wpa3-sae", "wpa3-transition", "wpa2-enterprise", "wpa3-enterprise-192", "other"}

// PMFs are the scan reader's words for protected management frames.
var PMFs = []string{"required", "capable", "off"}

// Bands are the Wi-Fi bands, as the link and scan readers name them.
var Bands = []string{"2.4", "5", "6"}

// Check normalises d (trimmed, sorted, de-duplicated) and refuses what
// can't be declared, with an ErrInvalid that says what to change. sentinels
// is the site's sentinels: a placement or link may name only one of them.
func Check(d Doc, sentinels []uuid.UUID) (Doc, error) {
	ours := func(id uuid.UUID) bool { return slices.Contains(sentinels, id) }

	var out Doc

	for _, p := range d.Sentinels {
		p.Place = strings.TrimSpace(p.Place)
		switch {
		case p.Place == "":
			continue
		case !ours(p.Sentinel):
			return Doc{}, invalid("a placement names a sentinel that isn't at this site")
		case utf8.RuneCountInString(p.Place) > maxPlace:
			return Doc{}, invalid("a place is at most %d characters", maxPlace)
		case slices.ContainsFunc(out.Sentinels, func(o Placement) bool { return o.Sentinel == p.Sentinel }):
			return Doc{}, invalid("a sentinel has two places; give it one")
		}
		out.Sentinels = append(out.Sentinels, p)
	}

	if len(d.Links) > maxLinks {
		return Doc{}, invalid("declare at most %d links", maxLinks)
	}
	for _, l := range d.Links {
		l.Iface, l.SSID, l.Duplex = strings.TrimSpace(l.Iface), strings.TrimSpace(l.SSID), strings.TrimSpace(l.Duplex)
		bands, err := checkBands(l.Bands)
		if err != nil {
			return Doc{}, err
		}
		l.Bands = bands
		switch {
		case !ours(l.Sentinel):
			return Doc{}, invalid("a link names a sentinel that isn't at this site")
		case l.Iface == "" || len(l.Iface) > maxIface:
			return Doc{}, invalid("each link names its interface, such as eth0 or wlan0")
		case len(l.SSID) > maxSSID:
			return Doc{}, invalid("a network name is at most %d bytes", maxSSID)
		case l.VLAN < 0 || l.VLAN > 4094:
			return Doc{}, invalid("a VLAN is between 1 and 4094, or 0 for untagged")
		case l.SpeedMbps < 0 || l.SpeedMbps > 400_000:
			return Doc{}, invalid("a link speed is in Mbit/s, such as 1000")
		case l.Duplex != "" && l.Duplex != "full" && l.Duplex != "half":
			return Doc{}, invalid("duplex is full or half")
		case l.Subnet.IsValid() && l.Gateway.IsValid() && !l.Subnet.Contains(l.Gateway):
			return Doc{}, invalid("the gateway %s isn't in the subnet %s", l.Gateway, l.Subnet)
		case slices.ContainsFunc(out.Links, func(o Link) bool { return o.Sentinel == l.Sentinel && o.Iface == l.Iface }):
			return Doc{}, invalid("%s is declared twice for one sentinel", l.Iface)
		}
		if l.Subnet.IsValid() {
			l.Subnet = l.Subnet.Masked()
		}
		out.Links = append(out.Links, l)
	}

	if len(d.Networks) > maxNetworks {
		return Doc{}, invalid("declare at most %d networks", maxNetworks)
	}
	for _, n := range d.Networks {
		n.SSID, n.Security, n.PMF = strings.TrimSpace(n.SSID), strings.TrimSpace(n.Security), strings.TrimSpace(n.PMF)
		bands, err := checkBands(n.Bands)
		if err != nil {
			return Doc{}, err
		}
		n.Bands = bands
		slices.Sort(n.Channels)
		n.Channels = slices.Compact(n.Channels)
		n.HeardBy = slices.Clone(n.HeardBy)
		slices.SortFunc(n.HeardBy, uuid.UUID.Compare)
		n.HeardBy = slices.Compact(n.HeardBy)
		switch {
		case slices.ContainsFunc(n.HeardBy, func(id uuid.UUID) bool { return !ours(id) }):
			return Doc{}, invalid("%s is to be heard by a sentinel that isn't at this site", label(n.SSID))
		case len(n.SSID) > maxSSID:
			return Doc{}, invalid("a network name is at most %d bytes", maxSSID)
		case !slices.Contains(Securities, n.Security):
			return Doc{}, invalid("%s needs its security: one of %s", label(n.SSID), strings.Join(Securities, ", "))
		case !slices.Contains(PMFs, n.PMF):
			return Doc{}, invalid("%s needs its PMF: required, capable or off", label(n.SSID))
		case slices.ContainsFunc(n.Channels, func(c int) bool { return c < 1 || c > 233 }):
			return Doc{}, invalid("channels are numbers from 1 to 233")
		case slices.ContainsFunc(out.Networks, func(o Network) bool { return o.SSID == n.SSID }):
			return Doc{}, invalid("%s is declared twice", label(n.SSID))
		}
		out.Networks = append(out.Networks, n)
	}

	for _, name := range d.Neighbours {
		name = strings.TrimSpace(name)
		switch {
		case name == "" || slices.Contains(out.Neighbours, name):
			continue
		case len(name) > maxSSID:
			return Doc{}, invalid("a network name is at most %d bytes", maxSSID)
		case slices.ContainsFunc(out.Networks, func(n Network) bool { return n.SSID == name }):
			return Doc{}, invalid("%s is both the site's network and a neighbour's; choose one", label(name))
		}
		out.Neighbours = append(out.Neighbours, name)
	}
	if len(out.Neighbours) > maxNeighbours {
		return Doc{}, invalid("list at most %d neighbours", maxNeighbours)
	}

	t := d.Thresholds
	switch {
	case t.WeakDBm != 0 && (t.WeakDBm < -100 || t.WeakDBm > -30):
		return Doc{}, invalid("a weak signal is between −100 and −30 dBm")
	case outside(t.GatewayMS, 1, 10_000), outside(t.DNSMS, 1, 10_000), outside(t.DoTMS, 1, 10_000), outside(t.HTTPMS, 1, 60_000):
		return Doc{}, invalid("a slow probe is a number of milliseconds, such as 150")
	case outside(t.GatewayLossPct, 1, 100):
		return Doc{}, invalid("gateway loss is a percentage from 1 to 100")
	}
	out.Thresholds = t

	vlans, err := checkVLANs(d.VLANs, ours)
	if err != nil {
		return Doc{}, err
	}
	out.VLANs = vlans

	ports, err := checkPorts(d.Ports, ours)
	if err != nil {
		return Doc{}, err
	}
	out.Ports = ports

	slices.SortFunc(out.Sentinels, func(a, b Placement) int { return a.Sentinel.Compare(b.Sentinel) })
	slices.SortFunc(out.Links, func(a, b Link) int {
		return cmp.Or(a.Sentinel.Compare(b.Sentinel), cmp.Compare(a.Iface, b.Iface))
	})
	slices.SortFunc(out.Networks, func(a, b Network) int { return cmp.Compare(a.SSID, b.SSID) })
	slices.Sort(out.Neighbours)

	return out, nil
}

func outside(v, lo, hi int) bool { return v != 0 && (v < lo || v > hi) }

func checkBands(in []string) ([]string, error) {
	var out []string
	for _, b := range in {
		b = strings.TrimSpace(b)
		switch {
		case b == "" || slices.Contains(out, b):
			continue
		case !slices.Contains(Bands, b):
			return nil, invalid("bands are 2.4, 5 and 6")
		}
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(slices.Index(Bands, a), slices.Index(Bands, b)) })
	return out, nil
}

// label is how a person reads a network's name: a hidden one has none.
func label(ssid string) string {
	if ssid == "" {
		return "the hidden network"
	}
	return strconv.Quote(ssid)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}
