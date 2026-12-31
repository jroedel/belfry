package declaredbus

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Adoption reads a week of reports, and wants a day of them before it
// offers itself: a sentinel that has run for an hour has seen one
// afternoon, not the site (docs/06's open question, settled at a day).
const (
	adoptWindow = 7 * 24 * time.Hour
	adoptAfter  = 24 * time.Hour
)

// How a network heard in scans is suggested. One heard well in at least
// half a sentinel's scans is the site's own; one heard in a fifth of them
// is a neighbour's; anything rarer passes by and is left out.
const (
	declareSignal  = -70
	declareShare   = 0.5
	neighbourShare = 0.2
)

// LinkRow is one link item as stored: an interface's state from At until
// the next row for it.
type LinkRow struct {
	Sentinel uuid.UUID
	Iface    string
	At       time.Time
	State    jsontext.Value
}

// ScanRow is one scan item as stored.
type ScanRow struct {
	Sentinel uuid.UUID
	Iface    string
	At       time.Time
	APs      jsontext.Value
}

// observedLink and observedAP are the link and scan readers' JSON
// (docs/05, "What is sent"), as far as adoption reads it.
type observedLink struct {
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway"`
	SpeedMbps int      `json:"speed_mbps"`
	Duplex    string   `json:"duplex"`
	VLAN      int      `json:"vlan"`
	Wireless  bool     `json:"wireless"`
	SSID      string   `json:"ssid"`
	BSSID     string   `json:"bssid"`
	Band      string   `json:"band"`
}

type observedAP struct {
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid"`
	Band      string `json:"band"`
	Channel   int    `json:"channel"`
	SignalDBm int    `json:"signal_dbm"`
	Security  string `json:"security"`
	FT        bool   `json:"ft"`
	PMF       string `json:"pmf"`
}

// Readiness is whether a site's sentinels have reported long enough to
// draft its declared state from.
type Readiness struct {
	// Since is the oldest report of the last week; zero for none.
	Since time.Time
	// Ready is true once that is a day old.
	Ready bool
}

// Ready says whether adoption has enough to go on, for a person who may
// see the site.
func (b *Business) Ready(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID) (Readiness, error) {
	if !a.CanView(siteID) {
		return Readiness{}, sitebus.ErrNotFound
	}
	since, err := b.storer.Earliest(ctx, siteID, now.Add(-adoptWindow))
	if err != nil {
		return Readiness{}, fmt.Errorf("reading when the site's sentinels started reporting: %w", err)
	}
	return Readiness{Since: since, Ready: !since.IsZero() && now.Sub(since) >= adoptAfter}, nil
}

// Adopt drafts the declared state from the last week of what the site's
// sentinels reported (docs/06, "Adopt, then review"): each interface's
// usual link, the networks heard well enough to be the site's own, the
// ones heard less as neighbours, and findings that shouldn't be declared
// as normal without a look. With a current version, the draft is that
// version plus what is new, so the page shows what adoption would add.
//
// Only admins and owners may. A draft already waiting is not replaced:
// someone's edits would be lost. Before a day of reports it refuses
// unless anyway is set.
func (b *Business) Adopt(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, anyway bool) (Draft, error) {
	switch {
	case !a.CanView(siteID):
		return Draft{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return Draft{}, sitebus.ErrForbidden
	}

	ready, err := b.Ready(ctx, now, a, siteID)
	switch {
	case err != nil:
		return Draft{}, err
	case ready.Since.IsZero():
		return Draft{}, invalid("the site's sentinels have reported nothing in the last week to draft from")
	case !ready.Ready && !anyway:
		return Draft{}, invalid("the site's sentinels have reported for %s only; a draft is better after a day. Tick \"draft anyway\" to go ahead", hours(now.Sub(ready.Since)))
	}

	var d Draft
	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		switch _, err := store.Draft(ctx, siteID); {
		case err == nil:
			return invalid("a draft is already waiting; approve or discard it before drafting again")
		case !isNoDraft(err):
			return err
		}

		cur, err := store.Current(ctx, siteID)
		if err != nil {
			return err
		}
		since := now.Add(-adoptWindow)
		links, err := store.Links(ctx, siteID, since)
		if err != nil {
			return err
		}
		scans, err := store.Scans(ctx, siteID, since)
		if err != nil {
			return err
		}
		ports, err := store.Ports(ctx, siteID, since)
		if err != nil {
			return err
		}
		sentinels, err := store.Sentinels(ctx, siteID)
		if err != nil {
			return err
		}

		doc, notes := draftFrom(cur.Doc, links, scans, ports, now)
		clean, err := Check(doc, sentinels)
		if err != nil {
			return fmt.Errorf("adoption drafted a document it can't declare: %w", err)
		}
		d = Draft{SiteID: siteID, Base: cur.Number, Doc: clean, Findings: notes, MadeAt: now.UTC(), MadeBy: actor.ID, Saved: true}
		return store.SaveDraft(ctx, d)
	})
	if err != nil {
		return Draft{}, fmt.Errorf("drafting the declared state: %w", err)
	}
	return d, nil
}

// draftFrom is cur plus what the reports add, and the notes about it:
// findings, and how often each drafted item was seen.
func draftFrom(cur Doc, links []LinkRow, scans []ScanRow, ports []PortRow, now time.Time) (Doc, []Finding) {
	doc := cur
	doc.Links = slices.Clone(cur.Links)
	doc.Networks = slices.Clone(cur.Networks)
	doc.Neighbours = slices.Clone(cur.Neighbours)

	var notes []Finding
	adopted := adoptLinks(links, now, &notes)
	for _, l := range adopted {
		if !slices.ContainsFunc(doc.Links, func(o Link) bool { return o.Sentinel == l.Sentinel && o.Iface == l.Iface }) {
			doc.Links = append(doc.Links, l)
		}
	}
	doc.VLANs = slices.Clone(cur.VLANs)
	for _, v := range adoptVLANs(adopted, &notes) {
		if !slices.ContainsFunc(doc.VLANs, func(o VLAN) bool { return o.Sentinel == v.Sentinel && o.Iface == v.Iface && o.ID == v.ID }) {
			doc.VLANs = append(doc.VLANs, v)
		}
	}

	doc.Ports = slices.Clone(cur.Ports)
	for _, p := range adoptPorts(ports, &notes) {
		if !slices.ContainsFunc(doc.Ports, func(o Port) bool { return o.Sentinel == p.Sentinel && o.Iface == p.Iface }) {
			doc.Ports = append(doc.Ports, p)
		}
	}

	nets, neighbours := adoptNetworks(scans, &notes)
	known := func(ssid string) bool {
		return slices.ContainsFunc(doc.Networks, func(n Network) bool { return n.SSID == ssid }) || slices.Contains(doc.Neighbours, ssid)
	}
	for _, n := range nets {
		// A declared network keeps all it says. One that names no sentinel
		// to hear it, as every one did before versions could (#96), gets
		// those that hear it well, for the reviewer to keep or untick.
		i := slices.IndexFunc(doc.Networks, func(o Network) bool { return o.SSID == n.SSID })
		switch {
		case i >= 0 && len(doc.Networks[i].HeardBy) == 0:
			doc.Networks[i].HeardBy = n.HeardBy
		case !known(n.SSID):
			doc.Networks = append(doc.Networks, n)
		}
	}
	for _, name := range neighbours {
		if !known(name) {
			doc.Neighbours = append(doc.Neighbours, name)
		}
	}
	return doc, notes
}

// linkKey is what of a link adoption would declare.
type linkKey struct {
	ssid, band, subnet, gateway, duplex string
	vlan, speed                         int
	wireless                            bool
}

// adoptLinks is each interface's state held longest over the window.
func adoptLinks(rows []LinkRow, now time.Time, notes *[]Finding) []Link {
	type iface struct {
		sentinel uuid.UUID
		name     string
	}
	held := map[iface]map[linkKey]time.Duration{}
	gateways := map[iface]map[string]bool{}
	subnets := map[iface]map[string]bool{}

	for i, r := range rows {
		end := now
		if i+1 < len(rows) && rows[i+1].Sentinel == r.Sentinel && rows[i+1].Iface == r.Iface {
			end = rows[i+1].At
		}
		var st observedLink
		if err := json.Unmarshal(r.State, &st); err != nil || !st.Up {
			continue
		}
		k := linkKey{ssid: st.SSID, band: st.Band, gateway: st.Gateway, duplex: st.Duplex, vlan: st.VLAN, wireless: st.Wireless}
		if !st.Wireless {
			k.speed = st.SpeedMbps
		}
		for _, a := range st.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				k.subnet = p.Masked().String()
				break
			}
		}
		at := iface{r.Sentinel, r.Iface}
		if held[at] == nil {
			held[at], gateways[at], subnets[at] = map[linkKey]time.Duration{}, map[string]bool{}, map[string]bool{}
		}
		held[at][k] += end.Sub(r.At)
		if k.gateway != "" {
			gateways[at][k.gateway] = true
		}
		if k.subnet != "" {
			subnets[at][k.subnet] = true
		}
	}

	var out []Link
	for at, states := range held {
		var (
			best  linkKey
			most  time.Duration
			total time.Duration
		)
		for k, d := range states {
			total += d
			if d > most || (d == most && k.subnet > best.subnet) {
				best, most = k, d
			}
		}
		if total <= 0 {
			continue
		}

		l := Link{Sentinel: at.sentinel, Iface: at.name, SSID: best.ssid, VLAN: best.vlan, SpeedMbps: best.speed, Duplex: best.duplex}
		if best.wireless && best.band != "" {
			l.Bands = []string{best.band}
		}
		if p, err := netip.ParsePrefix(best.subnet); err == nil {
			l.Subnet = p
		}
		if g, err := netip.ParseAddr(best.gateway); err == nil && (!l.Subnet.IsValid() || l.Subnet.Contains(g)) {
			l.Gateway = g
		}
		out = append(out, l)

		note := func(says string) {
			*notes = append(*notes, Finding{Part: PartLinks, Sentinel: at.sentinel, Item: at.name, Says: says})
		}
		*notes = append(*notes, Finding{Part: PartLinks, Sentinel: at.sentinel, Item: at.name, Seen: true,
			Says: fmt.Sprintf("held this %d%% of the time it was up", percent(most, total))})
		if !best.wireless && best.speed > 0 && best.speed < 100 {
			note(fmt.Sprintf("a wired link at %d Mbit/s", best.speed))
		}
		if !best.wireless && best.duplex == "half" {
			note("a wired link at half duplex")
		}
		if len(gateways[at]) > 1 {
			note("the gateway changed during the week: " + strings.Join(slices.Sorted(maps.Keys(gateways[at])), ", "))
		}
		if len(subnets[at]) > 1 {
			note("the subnet changed during the week: " + strings.Join(slices.Sorted(maps.Keys(subnets[at])), ", "))
		}
	}
	slices.SortFunc(out, func(a, b Link) int { return cmp.Or(a.Sentinel.Compare(b.Sentinel), cmp.Compare(a.Iface, b.Iface)) })
	return out
}

// heard is what the scans said about one network name.
type heard struct {
	securities, pmfs map[string]int
	ft               map[bool]int
	bands            map[string]bool
	bssids           map[string]observedAP
	best             int
	// in counts, per sentinel, the scans the name was in, and bestOf is
	// the best signal each heard it at.
	in, bestOf map[uuid.UUID]int
}

// adoptNetworks sorts the names heard into the site's networks and its
// neighbours'.
func adoptNetworks(rows []ScanRow, notes *[]Finding) ([]Network, []string) {
	scans := map[uuid.UUID]int{}
	names := map[string]*heard{}

	for _, r := range rows {
		var aps []observedAP
		if err := json.Unmarshal(r.APs, &aps); err != nil {
			continue
		}
		scans[r.Sentinel]++
		seen := map[string]bool{}
		for _, ap := range aps {
			h := names[ap.SSID]
			if h == nil {
				h = &heard{securities: map[string]int{}, pmfs: map[string]int{}, ft: map[bool]int{}, bands: map[string]bool{},
					bssids: map[string]observedAP{}, best: ap.SignalDBm, in: map[uuid.UUID]int{}, bestOf: map[uuid.UUID]int{}}
				names[ap.SSID] = h
			}
			h.securities[ap.Security]++
			h.pmfs[ap.PMF]++
			h.ft[ap.FT]++
			if ap.Band != "" {
				h.bands[ap.Band] = true
			}
			h.bssids[ap.BSSID] = ap
			h.best = max(h.best, ap.SignalDBm)
			if b, ok := h.bestOf[r.Sentinel]; !ok || ap.SignalDBm > b {
				h.bestOf[r.Sentinel] = ap.SignalDBm
			}
			if !seen[ap.SSID] {
				seen[ap.SSID] = true
				h.in[r.Sentinel]++
			}
		}
	}

	var (
		nets       []Network
		neighbours []string
	)
	for _, name := range slices.Sorted(maps.Keys(names)) {
		h := names[name]
		share := 0.0
		for s, n := range h.in {
			share = max(share, float64(n)/float64(scans[s]))
		}
		seen := fmt.Sprintf("heard in %d%% of scans, at best %d dBm", int(share*100+0.5), h.best)
		note := func(says string, isSeen bool) {
			*notes = append(*notes, Finding{Part: PartNetworks, Item: name, Says: says, Seen: isSeen})
		}

		switch {
		case share >= declareShare && h.best >= declareSignal:
			n := Network{SSID: name, Security: commonest(h.securities), PMF: commonest(h.pmfs), FT: h.ft[true] > h.ft[false]}
			n.Bands = slices.Collect(maps.Keys(h.bands))
			for s, in := range h.in {
				if float64(in)/float64(scans[s]) >= declareShare && h.bestOf[s] >= declareSignal {
					n.HeardBy = append(n.HeardBy, s)
				}
			}
			if !slices.Contains(Securities, n.Security) {
				n.Security = "other"
			}
			if !slices.Contains(PMFs, n.PMF) {
				n.PMF = "off"
			}
			nets = append(nets, n)
			note(seen+"; declared as the site's", true)
		case share >= neighbourShare && name != "":
			neighbours = append(neighbours, name)
			note(seen+"; listed as a neighbour's", true)
			continue
		default:
			note(seen+"; left out", true)
			continue
		}

		if len(h.securities) > 1 {
			note("heard with more than one security: "+strings.Join(slices.Sorted(maps.Keys(h.securities)), ", "), false)
		}
		if len(h.ft) > 1 {
			note("fast roaming offered by some of its access points and not others", false)
		}
		if len(h.pmfs) > 1 {
			note("PMF differs between its access points: "+strings.Join(slices.Sorted(maps.Keys(h.pmfs)), ", "), false)
		}
	}
	return nets, neighbours
}

func commonest(counts map[string]int) string {
	var best string
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		if counts[k] > counts[best] {
			best = k
		}
	}
	return best
}

func percent(part, whole time.Duration) int { return int(float64(part)/float64(whole)*100 + 0.5) }

func hours(d time.Duration) string {
	h := int(d.Hours())
	switch {
	case h < 1:
		return strconv.Itoa(int(d.Minutes())) + " minutes"
	case h == 1:
		return "an hour"
	}
	return strconv.Itoa(h) + " hours"
}
