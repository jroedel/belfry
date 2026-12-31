package apiapp

import (
	"context"
	"net/netip"
	"strings"

	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/business/wire"
)

// Proposing changes to a site rather than a sentinel (docs/08): its
// declared state, or its probe targets or alert rules. The declared state
// is proposed whole, in the shape declared_state answers with, edited.

type proposeDeclaredInput struct {
	Site      string   `json:"site" jsonschema:"the site's id"`
	Base      int      `json:"base" jsonschema:"the version this edits: declared_state's version"`
	Declared  Declared `json:"declared" jsonschema:"the whole declared state as it should be: declared_state's declared, edited. Network names go in observed.ssid as they come"`
	Reasoning string   `json:"reasoning" jsonschema:"why, for the admins: what you saw, such as a controller's settings that the declared state should say"`
	Effect    string   `json:"effect,omitempty" jsonschema:"what changes once approved; belfry says it if not given"`
}

type proposeSettingsInput struct {
	Site       string          `json:"site" jsonschema:"the site's id"`
	Probes     *wire.Probes    `json:"probe_targets,omitempty" jsonschema:"the site's probe targets as they should be, whole: dns_name, dns, dot, http, ntp (site_status shows them now)"`
	AlertRules *alertbus.Rules `json:"alert_rules,omitempty" jsonschema:"the site's alert rules as they should be, whole"`
	Reasoning  string          `json:"reasoning" jsonschema:"why, for the admins"`
	Effect     string          `json:"effect" jsonschema:"what changes once approved, such as: sentinels also probe 192.0.2.53 from their next minute"`
}

var proposeDeclaredChange = tool[proposeDeclaredInput, proposalOutput]{
	name: "propose_declared_change",
	description: "Proposes a new version of a site's declared state, for its admins to approve in the console: read declared_state, edit its declared, and send it whole with the version it edits as base. " +
		"Thresholds left at belfry's defaults stay defaults. An admin approving it states the site's admins are authorised to test the networks it declares. Only for a site's admins' keys.",
	call: func(ctx context.Context, a app, c caller, in proposeDeclaredInput) (proposalOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return proposalOutput{}, err
		}
		doc, err := docFrom(in.Declared)
		if err != nil {
			return proposalOutput{}, err
		}
		p, err := a.Proposals.ProposeDeclared(ctx, a.Now(), c.actor, c.access, siteID, declaredbus.Proposed{Base: in.Base, Doc: doc}, in.Reasoning, in.Effect)
		if err != nil {
			return proposalOutput{}, err
		}
		return proposalOutput{Proposal: a.proposal(a.Now(), p), Next: proposalNext}, nil
	},
}

var proposeSettings = tool[proposeSettingsInput, proposalOutput]{
	name: "propose_settings",
	description: "Proposes new probe targets or new alert rules for a site, whole, one of the two at a time, for its admins to approve in the console. " +
		"Thresholds are declared state: propose_declared_change. Only for a site's admins' keys.",
	call: func(ctx context.Context, a app, c caller, in proposeSettingsInput) (proposalOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return proposalOutput{}, err
		}
		p, err := a.Proposals.ProposeSettings(ctx, a.Now(), c.actor, c.access, siteID,
			proposalbus.SettingsParams{Probes: in.Probes, Rules: in.AlertRules}, in.Reasoning, in.Effect)
		if err != nil {
			return proposalOutput{}, err
		}
		return proposalOutput{Proposal: a.proposal(a.Now(), p), Next: proposalNext}, nil
	},
}

type proposePlacesInput struct {
	Site      string   `json:"site" jsonschema:"the site's id"`
	Places    []string `json:"places" jsonschema:"names to add to the site's places, each up to 40 characters, such as: kitchen, hall upstairs"`
	Reasoning string   `json:"reasoning" jsonschema:"why, for the admins"`
	Effect    string   `json:"effect,omitempty"`
}

var proposePlaces = tool[proposePlacesInput, proposalOutput]{
	name: "propose_places",
	description: "Proposes adding names to a site's places, the buttons a person taps during a walkabout to say where the sentinel is; for its admins to approve in the console. " +
		"site_status lists the places it has. Only for a site's admins' keys.",
	call: func(ctx context.Context, a app, c caller, in proposePlacesInput) (proposalOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return proposalOutput{}, err
		}
		p, err := a.Proposals.ProposePlaces(ctx, a.Now(), c.actor, c.access, siteID, in.Places, in.Reasoning, in.Effect)
		if err != nil {
			return proposalOutput{}, err
		}
		return proposalOutput{Proposal: a.proposal(a.Now(), p), Next: proposalNext}, nil
	},
}

// docFrom reads a declared state in declared_state's shape. A threshold at
// belfry's default stays the default rather than becoming a declared one.
func docFrom(d Declared) (declaredbus.Doc, error) {
	var doc declaredbus.Doc
	for _, p := range d.Sentinels {
		id, err := parseID("a placement's sentinel", p.Sentinel)
		if err != nil {
			return doc, err
		}
		doc.Sentinels = append(doc.Sentinels, declaredbus.Placement{Sentinel: id, Place: p.Place})
	}
	for _, l := range d.Links {
		id, err := parseID("a link's sentinel", l.Sentinel)
		if err != nil {
			return doc, err
		}
		link := declaredbus.Link{Sentinel: id, Iface: l.Iface, SSID: l.Observed.SSID, Bands: l.Bands, VLAN: l.VLAN, SpeedMbps: l.SpeedMbps, Duplex: l.Duplex}
		if s := strings.TrimSpace(l.Subnet); s != "" {
			if link.Subnet, err = netip.ParsePrefix(s); err != nil {
				return doc, invalid("%q is not a subnet, like 192.0.2.0/24", s)
			}
		}
		if g := strings.TrimSpace(l.Gateway); g != "" {
			if link.Gateway, err = netip.ParseAddr(g); err != nil {
				return doc, invalid("%q is not an address", g)
			}
		}
		doc.Links = append(doc.Links, link)
	}
	for _, n := range d.Networks {
		net := declaredbus.Network{
			SSID: n.Observed.SSID, Security: n.Security, FT: n.FT, PMF: n.PMF, Bands: n.Bands, Channels: n.Channels,
		}
		for _, s := range n.HeardBy {
			id, err := parseID("a network's heard_by sentinel", s)
			if err != nil {
				return doc, err
			}
			net.HeardBy = append(net.HeardBy, id)
		}
		doc.Networks = append(doc.Networks, net)
	}
	doc.Neighbours = d.Observed.Neighbours
	for _, v := range d.VLANs {
		id, err := parseID("a VLAN's sentinel", v.Sentinel)
		if err != nil {
			return doc, err
		}
		vl := declaredbus.VLAN{Sentinel: id, Iface: v.Iface, ID: v.ID, Name: v.Name}
		if s := strings.TrimSpace(v.Subnet); s != "" {
			if vl.Subnet, err = netip.ParsePrefix(s); err != nil {
				return doc, invalid("%q is not a subnet, like 192.0.2.0/24", s)
			}
		}
		if g := strings.TrimSpace(v.Gateway); g != "" {
			if vl.Gateway, err = netip.ParseAddr(g); err != nil {
				return doc, invalid("%q is not an address", g)
			}
		}
		for _, list := range []struct {
			in  []string
			out *[]declaredbus.Target
		}{{v.Must, &vl.Must}, {v.MustNot, &vl.MustNot}} {
			for _, s := range list.in {
				t, err := declaredbus.ParseTarget(s)
				if err != nil {
					return doc, err
				}
				*list.out = append(*list.out, t)
			}
		}
		doc.VLANs = append(doc.VLANs, vl)
	}
	for _, p := range d.Ports {
		id, err := parseID("a port's sentinel", p.Sentinel)
		if err != nil {
			return doc, err
		}
		port := declaredbus.Port{Sentinel: id, Iface: p.Iface, BPDUs: p.BPDUs, Neighbour: p.Observed.Neighbour, NeighbourPort: p.Observed.NeighbourPort}
		if s := strings.TrimSpace(p.DHCP); s != "" {
			if port.DHCP, err = netip.ParseAddr(s); err != nil {
				return doc, invalid("%q is not an address", s)
			}
		}
		doc.Ports = append(doc.Ports, port)
	}

	def, t := declaredbus.DefaultThresholds, d.Thresholds
	keep := func(v, dflt int) int {
		if v == dflt {
			return 0
		}
		return v
	}
	doc.Thresholds = declaredbus.Thresholds{
		WeakDBm: keep(t.WeakDBm, def.WeakDBm), GatewayMS: keep(t.GatewayMS, def.GatewayMS), DNSMS: keep(t.DNSMS, def.DNSMS),
		DoTMS: keep(t.DoTMS, def.DoTMS), HTTPMS: keep(t.HTTPMS, def.HTTPMS), GatewayLossPct: keep(t.GatewayLossPct, def.GatewayLossPct),
	}
	return doc, nil
}
