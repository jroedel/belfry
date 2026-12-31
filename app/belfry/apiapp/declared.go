package apiapp

import (
	"context"
	"uuid"

	"github.com/jroedel/belfry/business/domain/declaredbus"
)

type declaredInput struct {
	Site    string `json:"site" jsonschema:"the site's id"`
	Version int    `json:"version,omitempty" jsonschema:"a version to read instead of the current one"`
	From    int    `json:"from,omitempty" jsonschema:"with to: the version to compare from"`
	To      int    `json:"to,omitempty" jsonschema:"with from: the version to compare to; the answer is then the changes between them"`
}

type declaredOutput struct {
	// Version is 0 while nothing has been approved.
	Version    int    `json:"version"`
	ApprovedAt string `json:"approved_at,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	Note       string `json:"note,omitempty"`

	Declared *Declared        `json:"declared,omitempty"`
	Changes  []DeclaredChange `json:"changes,omitempty"`

	// DraftWaiting is true while an admin's draft waits for approval.
	DraftWaiting bool   `json:"draft_waiting"`
	URL          string `json:"url"`
}

// Declared is a version of a site's declared state. Network names were
// first heard on the air before an admin declared them, so they sit under
// "observed" like anything else a sentinel read.
type Declared struct {
	Sentinels  []DeclaredPlacement `json:"sentinels"`
	Links      []DeclaredLink      `json:"links"`
	Networks   []DeclaredNetwork   `json:"networks"`
	Thresholds DeclaredThresholds  `json:"thresholds"`
	VLANs      []DeclaredVLAN      `json:"vlans,omitempty" jsonschema:"the VLANs on sentinels' trunk ports, and what each must and must not reach; a segmentation run checks them"`
	Ports      []DeclaredPort      `json:"ports,omitempty" jsonschema:"what each wired sentinel interface should hear on its port: BPDUs, the LLDP neighbour, the one DHCP server; port listen checks them"`
	Observed   DeclaredObserved    `json:"observed"`
}

// DeclaredPort is what one wired sentinel interface should hear on its
// port. The neighbour is the name a switch announced over LLDP before an
// admin declared it, so it sits under "observed".
type DeclaredPort struct {
	Sentinel string               `json:"sentinel"`
	Iface    string               `json:"iface" jsonschema:"the wired interface, such as eth0"`
	BPDUs    string               `json:"bpdus,omitempty" jsonschema:"expected or none: whether spanning-tree BPDUs should arrive; empty declares nothing"`
	DHCP     string               `json:"dhcp,omitempty" jsonschema:"the one DHCP server that should answer on this port, as its replies identify it"`
	Observed DeclaredPortObserved `json:"observed"`
}

type DeclaredPortObserved struct {
	Neighbour     string `json:"neighbour,omitempty" jsonschema:"the LLDP neighbour expected: its system name, or chassis id when it sends no name"`
	NeighbourPort string `json:"neighbour_port,omitempty" jsonschema:"the port id it should announce; needs the neighbour"`
}

// DeclaredVLAN is one VLAN on a sentinel's trunk port. Its name and
// targets are an admin's words.
type DeclaredVLAN struct {
	Sentinel string   `json:"sentinel"`
	Iface    string   `json:"iface" jsonschema:"the trunk interface, such as eth0"`
	ID       int      `json:"id"`
	Name     string   `json:"name,omitempty"`
	Subnet   string   `json:"subnet,omitempty"`
	Gateway  string   `json:"gateway,omitempty"`
	Must     []string `json:"must,omitempty" jsonschema:"targets that must be reachable from it: an address or host name, with :port for a TCP connect (a ping without), vlan 10 for that VLAN's gateway, or internet"`
	MustNot  []string `json:"must_not,omitempty" jsonschema:"targets that must not be reachable from it, written the same way"`
}

type DeclaredObserved struct {
	Neighbours []string `json:"neighbours" jsonschema:"network names that are known and fine to hear"`
}

type DeclaredPlacement struct {
	Sentinel string `json:"sentinel"`
	Place    string `json:"place"`
}

type DeclaredLink struct {
	Sentinel  string              `json:"sentinel"`
	Iface     string              `json:"iface"`
	Bands     []string            `json:"bands,omitempty"`
	VLAN      int                 `json:"vlan" jsonschema:"0 is untagged"`
	Subnet    string              `json:"subnet,omitempty"`
	Gateway   string              `json:"gateway,omitempty"`
	SpeedMbps int                 `json:"speed_mbps,omitempty" jsonschema:"the slowest speed that is fine"`
	Duplex    string              `json:"duplex,omitempty"`
	Observed  NetworkNameObserved `json:"observed"`
}

type DeclaredNetwork struct {
	Security string              `json:"security"`
	FT       bool                `json:"ft"`
	PMF      string              `json:"pmf"`
	Bands    []string            `json:"bands,omitempty"`
	Channels []int               `json:"channels,omitempty" jsonschema:"none means the access points choose"`
	HeardBy  []string            `json:"heard_by,omitempty" jsonschema:"ids of the sentinels expected to hear it from where they are; one that stops hearing it is drift. None means not hearing it is no drift"`
	Observed NetworkNameObserved `json:"observed"`
}

type NetworkNameObserved struct {
	SSID string `json:"ssid,omitempty" jsonschema:"the network's name; empty for a hidden network, or a wired link"`
}

// DeclaredThresholds are the site's, with belfry's defaults filled in.
type DeclaredThresholds struct {
	WeakDBm        int `json:"weak_dbm"`
	GatewayMS      int `json:"gateway_ms"`
	GatewayLossPct int `json:"gateway_loss_pct"`
	DNSMS          int `json:"dns_ms"`
	DoTMS          int `json:"dot_ms"`
	HTTPMS         int `json:"http_ms"`
}

// DeclaredChange is one difference between two versions. Its item and
// values may be network names, so they are observed text.
type DeclaredChange struct {
	Part     string                 `json:"part"`
	Sentinel string                 `json:"sentinel,omitempty"`
	Field    string                 `json:"field,omitempty" jsonschema:"the field that changed; empty when the whole item was added or removed"`
	Observed DeclaredChangeObserved `json:"observed"`
}

type DeclaredChangeObserved struct {
	Item string `json:"item,omitempty"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

var declaredState = tool[declaredInput, declaredOutput]{
	name: "declared_state",
	description: "A site's declared state: what it should look like from its sentinels (where each is placed, what each interface should be attached to, the networks the site broadcasts, neighbours' networks that are fine to hear, the thresholds for weak signal and slow probes, the VLANs on trunk ports with what each must and must not reach, and what each wired port should hear). " +
		"The current version, an older one, or the changes between two. Versions are approved by the site's admins in belfry's console.",
	call: func(ctx context.Context, a app, c caller, in declaredInput) (declaredOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return declaredOutput{}, err
		}
		out := declaredOutput{URL: a.base.JoinPath("sites", siteID.String(), "declared").String()}
		if _, out.DraftWaiting, err = a.Declared.Draft(ctx, c.access, siteID); err != nil {
			return declaredOutput{}, err
		}

		if in.From > 0 || in.To > 0 {
			if in.From <= 0 || in.To <= 0 {
				return declaredOutput{}, invalid("give both from and to, as version numbers")
			}
			older, err := a.Declared.Version(ctx, c.access, siteID, in.From)
			if err != nil {
				return declaredOutput{}, err
			}
			newer, err := a.Declared.Version(ctx, c.access, siteID, in.To)
			if err != nil {
				return declaredOutput{}, err
			}
			out.Version, out.ApprovedAt, out.ApprovedBy, out.Note = newer.Number, stamp(newer.ApprovedAt), newer.ApprovedByLabel, newer.Note
			out.Changes = toAppChanges(declaredbus.Diff(older.Doc, newer.Doc))
			if out.Changes == nil {
				out.Changes = []DeclaredChange{}
			}
			return out, nil
		}

		var v declaredbus.Version
		if in.Version > 0 {
			v, err = a.Declared.Version(ctx, c.access, siteID, in.Version)
		} else {
			v, err = a.Declared.Current(ctx, c.access, siteID)
		}
		if err != nil || v.Number == 0 {
			return out, err
		}
		out.Version, out.ApprovedAt, out.ApprovedBy, out.Note = v.Number, stamp(v.ApprovedAt), v.ApprovedByLabel, v.Note
		out.Declared = toAppDeclared(v.Doc)
		return out, nil
	},
}

func toAppDeclared(d declaredbus.Doc) *Declared {
	out := &Declared{
		Sentinels: []DeclaredPlacement{}, Links: []DeclaredLink{}, Networks: []DeclaredNetwork{}, VLANs: []DeclaredVLAN{}, Ports: []DeclaredPort{},
		Observed: DeclaredObserved{Neighbours: append([]string{}, d.Neighbours...)},
	}
	for _, p := range d.Sentinels {
		out.Sentinels = append(out.Sentinels, DeclaredPlacement{Sentinel: p.Sentinel.String(), Place: p.Place})
	}
	for _, l := range d.Links {
		dl := DeclaredLink{Sentinel: l.Sentinel.String(), Iface: l.Iface, Bands: l.Bands, VLAN: l.VLAN,
			SpeedMbps: l.SpeedMbps, Duplex: l.Duplex, Observed: NetworkNameObserved{SSID: l.SSID}}
		if l.Subnet.IsValid() {
			dl.Subnet = l.Subnet.String()
		}
		if l.Gateway.IsValid() {
			dl.Gateway = l.Gateway.String()
		}
		out.Links = append(out.Links, dl)
	}
	for _, n := range d.Networks {
		dn := DeclaredNetwork{Security: n.Security, FT: n.FT, PMF: n.PMF,
			Bands: n.Bands, Channels: n.Channels, Observed: NetworkNameObserved{SSID: n.SSID}}
		for _, id := range n.HeardBy {
			dn.HeardBy = append(dn.HeardBy, id.String())
		}
		out.Networks = append(out.Networks, dn)
	}
	for _, v := range d.VLANs {
		dv := DeclaredVLAN{Sentinel: v.Sentinel.String(), Iface: v.Iface, ID: v.ID, Name: v.Name}
		if v.Subnet.IsValid() {
			dv.Subnet = v.Subnet.String()
		}
		if v.Gateway.IsValid() {
			dv.Gateway = v.Gateway.String()
		}
		for _, t := range v.Must {
			dv.Must = append(dv.Must, t.String())
		}
		for _, t := range v.MustNot {
			dv.MustNot = append(dv.MustNot, t.String())
		}
		out.VLANs = append(out.VLANs, dv)
	}
	for _, p := range d.Ports {
		dp := DeclaredPort{Sentinel: p.Sentinel.String(), Iface: p.Iface, BPDUs: p.BPDUs,
			Observed: DeclaredPortObserved{Neighbour: p.Neighbour, NeighbourPort: p.NeighbourPort}}
		if p.DHCP.IsValid() {
			dp.DHCP = p.DHCP.String()
		}
		out.Ports = append(out.Ports, dp)
	}
	t := d.Thresholds.Effective()
	out.Thresholds = DeclaredThresholds{WeakDBm: t.WeakDBm, GatewayMS: t.GatewayMS, GatewayLossPct: t.GatewayLossPct,
		DNSMS: t.DNSMS, DoTMS: t.DoTMS, HTTPMS: t.HTTPMS}
	return out
}

func toAppChanges(changes []declaredbus.Change) []DeclaredChange {
	var out []DeclaredChange
	for _, c := range changes {
		dc := DeclaredChange{Part: c.Part.String(), Field: c.Field, Observed: DeclaredChangeObserved{Item: c.Item, From: c.From, To: c.To}}
		if c.Sentinel != (uuid.UUID{}) {
			dc.Sentinel = c.Sentinel.String()
		}
		out = append(out, dc)
	}
	return out
}

// Drift is one difference between the declared state and what a sentinel
// reported. What it names and what was reported came from the network.
type Drift struct {
	ID           string        `json:"id"`
	Sentinel     string        `json:"sentinel"`
	SentinelName string        `json:"sentinel_name"`
	Part         string        `json:"part" jsonschema:"links, networks or thresholds"`
	Field        string        `json:"field"`
	Declared     string        `json:"declared" jsonschema:"what the declared state says, in words"`
	Version      int           `json:"version" jsonschema:"the declared state's version it was found against"`
	State        string        `json:"state" jsonschema:"open or cleared"`
	OpenedAt     string        `json:"opened_at"`
	LastSeenAt   string        `json:"last_seen_at"`
	ClearedAt    string        `json:"cleared_at,omitempty"`
	ClearReason  string        `json:"clear_reason,omitempty"`
	Observed     DriftObserved `json:"observed"`
	URL          string        `json:"url"`
}

type DriftObserved struct {
	Item     string `json:"item" jsonschema:"the interface, network name or probe target"`
	Reported string `json:"reported" jsonschema:"what the sentinel reported"`
}

func (a app) drift(d declaredbus.Drift) Drift {
	state := "open"
	if !d.ClearedAt.IsZero() {
		state = "cleared"
	}
	return Drift{
		ID: d.ID.String(), Sentinel: d.SentinelID.String(), SentinelName: d.SentinelName, Part: d.Part.String(), Field: d.Field,
		Declared: d.Declared, Version: d.Version, State: state, OpenedAt: stamp(d.OpenedAt), LastSeenAt: stamp(d.LastSeenAt),
		ClearedAt: stamp(d.ClearedAt), ClearReason: d.ClearReason,
		Observed: DriftObserved{Item: d.Item, Reported: d.Observed},
		URL:      a.base.JoinPath("sites", d.SiteID.String(), "drift").String(),
	}
}

type driftOutput struct {
	Drift []Drift `json:"drift"`
}

var driftTool = tool[alertsInput, driftOutput]{
	name: "drift",
	description: "Where a site's sentinels' reports differ from its declared state: each open difference, then those cleared in the last 30 days, with what is declared, what was reported, and why it cleared. " +
		"belfry checks every minute; it reports drift and never fixes it.",
	call: func(ctx context.Context, a app, c caller, in alertsInput) (driftOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return driftOutput{}, err
		}
		list, err := a.Declared.Drifts(ctx, a.Now(), c.access, siteID, in.Limit)
		if err != nil {
			return driftOutput{}, err
		}
		out := driftOutput{Drift: make([]Drift, 0, len(list))}
		for _, d := range list {
			out.Drift = append(out.Drift, a.drift(d))
		}
		return out, nil
	},
}
