package declaredbus

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Drift is checked every minute rather than inside each batch, for the
// reason the alert engine gives (docs/07): it compares the current state of
// things, and an outbox can deliver an old batch late. So drift shows within
// a minute of the batch that reveals it.
const (
	// scanWindow is three scan rounds: how a declared network looks is
	// judged by anything heard in it.
	scanWindow = 15 * time.Minute
	// unheardFor is how long a sentinel expected to hear a network must
	// miss it before that is drift, and heardRounds how many of its scans
	// in a row must hear it before that clears, and how many it needs to
	// be judged at all. They differ on purpose (#96): a sentinel at the
	// edge of a network's range misses three rounds often and catches a
	// stray one now and then, and with one window for both, each stray
	// scan cleared the drift and opened it again, as a new alert.
	unheardFor  = time.Hour
	heardRounds = 3
	// slowFor is how many minute summaries in a row must be over a
	// threshold, and probeGone how long a series may be silent before its
	// drift is cleared as no longer reported.
	slowFor   = 5
	probeGone = 30 * time.Minute
	// newNetworkSignal is how well an undeclared network must be heard to
	// be news (scan.new_network), and newNetworkEvery how often one name
	// may be news.
	// portWindow is how much port listen drift reads: as much as scans.
	portWindow = scanWindow

	newNetworkSignal = -70
	newNetworkEvery  = 24 * time.Hour
)

// Drift is one difference between the declared state and what sentinels
// report (docs/06, "Drift"): open until the observation matches again or
// the declared state changes to match.
type Drift struct {
	ID           uuid.UUID
	SiteID       uuid.UUID
	SentinelID   uuid.UUID
	SentinelName string

	Part Part
	// Key is the item's identity within its part, with the sentinel and
	// interface where it belongs to one; Item is how a person reads it:
	// "eth0", "a-hall", "dns 192.0.2.53". A network's name is observed
	// text.
	Key   string
	Iface string
	Item  string
	Field string

	Declared, Observed string
	// Version is the declared state's version it was opened against.
	Version int

	OpenedAt    time.Time
	LastSeenAt  time.Time
	ClearedAt   time.Time
	ClearReason string
}

// Episode is the drift's episode, as its events carry it: one per declared
// item and field, so an alert on drift follows the item (docs/07).
func (d Drift) Episode() string {
	return "drift:" + d.Part.String() + ":" + d.Key + ":" + d.Field
}

// EventType is the drift event type of a part (docs/07): drift.link,
// drift.network, drift.probe, drift.vlan, drift.reachability, drift.port.
func EventType(p Part) string {
	switch p {
	case PartVLANs:
		return "drift.vlan"
	case PartLinks:
		return "drift.link"
	case PartNetworks:
		return "drift.network"
	case PartThresholds:
		return "drift.probe"
	}
	return "drift." + p.String()
}

// Event is an event belfry raises itself, from the declared state.
type Event struct {
	SiteID     uuid.UUID
	SentinelID uuid.UUID
	At         time.Time
	Iface      string
	Target     string
	Type       string
	Body       []byte
	Episode    string
}

// SentinelRef is one of a site's sentinels as drift needs it.
type SentinelRef struct {
	ID      uuid.UUID
	Name    string
	Retired bool
}

// ObservationRow is one minute summary of a probe.
type ObservationRow struct {
	Sentinel uuid.UUID
	Iface    string
	Metric   string
	Target   string
	At       time.Time
	Mean     float64
}

// DriftStorer is what drift needs from storage, besides Storer.
type DriftStorer interface {
	// Currents is every unarchived site's current version.
	Currents(ctx context.Context) ([]Version, error)
	SiteSentinels(ctx context.Context, siteID uuid.UUID) ([]SentinelRef, error)
	// LatestLinks is each interface's newest link row.
	LatestLinks(ctx context.Context, siteID uuid.UUID) ([]LinkRow, error)
	// ProbeObservations is the site's probe summaries since since, by time.
	ProbeObservations(ctx context.Context, siteID uuid.UUID, since time.Time) ([]ObservationRow, error)

	// OpenDrift is the site's open drift.
	OpenDrift(ctx context.Context, siteID uuid.UUID) ([]Drift, error)
	// InsertDrift opens d, and reports false when the same item and field
	// is already open.
	InsertDrift(ctx context.Context, d Drift) (bool, error)
	TouchDrift(ctx context.Context, id uuid.UUID, at time.Time, observed string) error
	// ClearDrift clears an open drift, and reports whether it was open.
	ClearDrift(ctx context.Context, id uuid.UUID, at time.Time, reason string) (bool, error)
	// Drifts is the site's open drift and what cleared since since, newest
	// first.
	Drifts(ctx context.Context, siteID uuid.UUID, since time.Time, limit int) ([]Drift, error)
	// OpenDriftCounts is how much drift each site has open.
	OpenDriftCounts(ctx context.Context) (map[uuid.UUID]int, error)

	InsertEvent(ctx context.Context, e Event) error
	// RecentEpisode reports whether the site has an event in episode
	// since since.
	RecentEpisode(ctx context.Context, siteID uuid.UUID, episode string, since time.Time) (bool, error)
}

// recentDrift is how far back a site's cleared drift is listed.
const recentDrift = 30 * 24 * time.Hour

// Drifts is a site's open drift and what cleared in the last 30 days, for a
// person who may see the site.
func (b *Business) Drifts(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, limit int) ([]Drift, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out, err := b.storer.Drifts(ctx, siteID, now.Add(-recentDrift), limit)
	if err != nil {
		return nil, fmt.Errorf("listing a site's drift: %w", err)
	}
	return out, nil
}

// OpenDriftCounts is how much drift each of the person's sites has open.
func (b *Business) OpenDriftCounts(ctx context.Context, a sitebus.Access) (map[uuid.UUID]int, error) {
	all, err := b.storer.OpenDriftCounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("counting open drift: %w", err)
	}
	maps.DeleteFunc(all, func(site uuid.UUID, _ int) bool { return !a.CanView(site) })
	return all, nil
}

// Check compares every site's current declared state with what its
// sentinels report, opening and clearing drift, and reports how many of
// each. One site's failure doesn't stop the others; they are joined.
func (b *Business) Check(ctx context.Context, now time.Time) (opened, cleared int, err error) {
	currents, err := b.storer.Currents(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("reading the declared states: %w", err)
	}
	var errs []error
	for _, v := range currents {
		o, c, err := b.checkSite(ctx, now, v)
		opened, cleared = opened+o, cleared+c
		if err != nil {
			errs = append(errs, fmt.Errorf("checking site %s for drift: %w", v.SiteID, err))
		}
	}
	return opened, cleared, errors.Join(errs...)
}

// CheckSite is Check for one site, as soon as it has a new version, so
// drift the new version matches clears at once.
func (b *Business) CheckSite(ctx context.Context, now time.Time, siteID uuid.UUID) (opened, cleared int, err error) {
	v, err := b.storer.Current(ctx, siteID)
	if err != nil {
		return 0, 0, fmt.Errorf("reading the declared state: %w", err)
	}
	return b.checkSite(ctx, now, v)
}

// difference is one thing found to differ, before it is drift.
type difference struct {
	part               Part
	sentinel           uuid.UUID
	key, iface, target string
	item, field        string
	declared, observed string
}

func (d difference) id() string { return d.part.String() + "|" + d.key + "|" + d.field }

// findings is what one look at a site found: the differences, the
// declared fields that had evidence to judge (whatever the verdict), the
// fields the version declares, and names newly heard.
type findings struct {
	diffs     []difference
	evaluated map[string]bool
	// declared is each declared field's value, as drift shows it.
	declared map[string]string
	news     []heardNew
	// series is the probe series reported in the last half hour.
	series map[string]bool
}

type heardNew struct {
	sentinel uuid.UUID
	iface    string
	ap       observedAP
}

func id(p Part, key, field string) string { return p.String() + "|" + key + "|" + field }

func (b *Business) checkSite(ctx context.Context, now time.Time, v Version) (opened, cleared int, err error) {
	sentinels, err := b.storer.SiteSentinels(ctx, v.SiteID)
	if err != nil {
		return 0, 0, err
	}
	active := map[uuid.UUID]bool{}
	for _, s := range sentinels {
		active[s.ID] = !s.Retired
	}

	f := findings{evaluated: map[string]bool{}, declared: map[string]string{}, series: map[string]bool{}}
	if v.Number > 0 {
		links, err := b.storer.LatestLinks(ctx, v.SiteID)
		if err != nil {
			return 0, 0, err
		}
		scans, err := b.storer.Scans(ctx, v.SiteID, now.Add(-unheardFor))
		if err != nil {
			return 0, 0, err
		}
		obs, err := b.storer.ProbeObservations(ctx, v.SiteID, now.Add(-probeGone))
		if err != nil {
			return 0, 0, err
		}
		ports, err := b.storer.Ports(ctx, v.SiteID, now.Add(-portWindow))
		if err != nil {
			return 0, 0, err
		}
		checkLinks(&f, v.Doc, links, active)
		driftPorts(&f, v.Doc, ports, active)
		checkNetworks(&f, v.Doc, scans, links, active, now)
		checkProbes(&f, v.Doc.Thresholds.Effective(), obs, now)
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		opened, cleared = 0, 0
		store := b.storer.WithTx(tx)

		open, err := store.OpenDrift(ctx, v.SiteID)
		if err != nil {
			return err
		}
		isOpen := map[string]Drift{}
		for _, d := range open {
			isOpen[id(d.Part, d.Key, d.Field)] = d
		}
		found := map[string]bool{}

		for _, df := range f.diffs {
			found[df.id()] = true
			if d, ok := isOpen[df.id()]; ok {
				if err := store.TouchDrift(ctx, d.ID, now, df.observed); err != nil {
					return err
				}
				continue
			}
			d := Drift{ID: uuid.NewV7(), SiteID: v.SiteID, SentinelID: df.sentinel, Part: df.part, Key: df.key, Iface: df.iface,
				Item: df.item, Field: df.field, Declared: df.declared, Observed: df.observed, Version: v.Number, OpenedAt: now, LastSeenAt: now}
			ok, err := store.InsertDrift(ctx, d)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := store.InsertEvent(ctx, driftEvent(d, df.target, "open", "", now)); err != nil {
				return err
			}
			opened++
		}

		for key, d := range isOpen {
			var reason string
			switch {
			case found[key]:
				continue
			case !active[d.SentinelID]:
				reason = "the sentinel was retired"
			case d.Part == PartVLANs || d.Part == PartReachability:
				// Judged by segmentation runs (segmentation.go): here only
				// when the declared state no longer says it.
				if v.Number > 0 && segDeclared(v.Doc, d) {
					continue
				}
				reason = "the declared state changed (version " + strconv.Itoa(v.Number) + ")"
			case v.Number > 0 && d.Part == PartThresholds && !f.series[d.Key]:
				// A probe series is declared by being reported; one gone
				// quiet for half an hour is a target removed, or a link
				// gone, not a change of the declared state.
				reason = "the probe is no longer reported"
			case v.Number > 0 && d.Part == PartNetworks && d.Field == "heard" && f.declared[key] == "":
				// Also how drift opened before a version could name who
				// should hear a network ends: no version changed then.
				reason = "the declared state doesn't expect this sentinel to hear it"
			case v.Number == 0 || f.declared[key] == "":
				reason = "the declared state changed (version " + strconv.Itoa(v.Number) + ")"
			case f.evaluated[key] && f.declared[key] != d.Declared:
				reason = "the declared state changed to match (version " + strconv.Itoa(v.Number) + ")"
			case f.evaluated[key]:
				reason = "it matches again"
			default:
				// No evidence either way, such as a sentinel offline: it
				// stays as it was.
				continue
			}
			ok, err := store.ClearDrift(ctx, d.ID, now, reason)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := store.InsertEvent(ctx, driftEvent(d, "", "cleared", reason, now)); err != nil {
				return err
			}
			cleared++
		}

		for _, n := range f.news {
			episode := "scan:new:" + n.ap.SSID
			recent, err := store.RecentEpisode(ctx, v.SiteID, episode, now.Add(-newNetworkEvery))
			if err != nil {
				return err
			}
			if recent {
				continue
			}
			body, _ := json.Marshal(map[string]any{"ssid": n.ap.SSID, "bssid": n.ap.BSSID, "signal_dbm": n.ap.SignalDBm, "security": n.ap.Security, "band": n.ap.Band})
			if err := store.InsertEvent(ctx, Event{SiteID: v.SiteID, SentinelID: n.sentinel, At: now, Iface: n.iface,
				Type: "scan.new_network", Body: body, Episode: episode}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return opened, cleared, nil
}

// driftEvent is the drift.* event that says d opened or cleared (docs/07).
func driftEvent(d Drift, target, state, reason string, at time.Time) Event {
	body, _ := json.Marshal(map[string]any{
		"item": d.Item, "field": d.Field, "declared": d.Declared, "observed": d.Observed,
		"state": state, "reason": reason, "version": d.Version,
	})
	return Event{SiteID: d.SiteID, SentinelID: d.SentinelID, At: at, Iface: d.Iface, Target: target,
		Type: EventType(d.Part), Body: body, Episode: d.Episode()}
}

// checkLinks compares each declared link with its interface's newest link
// row, field by field.
func checkLinks(f *findings, doc Doc, rows []LinkRow, active map[uuid.UUID]bool) {
	latest := map[string]LinkRow{}
	for _, r := range rows {
		latest[r.Sentinel.String()+"/"+r.Iface] = r
	}

	for _, l := range doc.Links {
		if !active[l.Sentinel] {
			continue
		}
		key := l.Sentinel.String() + "/" + l.Iface
		values := map[string]string{"up": "up", "vlan": vlanText(l.VLAN), "network": l.SSID, "bands": "", "subnet": prefix(l),
			"gateway": gateway(l), "speed": mbps(l.SpeedMbps), "duplex": l.Duplex}
		if len(l.Bands) > 0 {
			values["bands"] = bands(l.Bands)
		}
		var fields []string
		for _, field := range slices.Sorted(maps.Keys(values)) {
			if values[field] != "" {
				fields = append(fields, field)
				f.declared[id(PartLinks, key, field)] = values[field]
			}
		}

		r, ok := latest[key]
		if !ok {
			continue
		}
		var st observedLink
		json.Unmarshal(r.State, &st)
		diff := func(field, declared, observed string) {
			f.diffs = append(f.diffs, difference{part: PartLinks, sentinel: l.Sentinel, key: key, iface: l.Iface,
				item: l.Iface, field: field, declared: declared, observed: observed})
		}

		f.evaluated[id(PartLinks, key, "up")] = true
		if !st.Up {
			diff("up", "up", "down")
			continue
		}
		for _, field := range fields {
			f.evaluated[id(PartLinks, key, field)] = true
		}

		if st.VLAN != l.VLAN {
			diff("vlan", vlanText(l.VLAN), vlanText(st.VLAN))
		}
		if l.SSID != "" && st.SSID != l.SSID {
			diff("network", l.SSID, orNone(st.SSID))
		}
		if len(l.Bands) > 0 && !slices.Contains(l.Bands, st.Band) {
			diff("bands", bands(l.Bands), orNone(st.Band))
		}
		if l.Subnet.IsValid() && !slices.ContainsFunc(st.Addresses, func(a string) bool {
			p, err := netip.ParsePrefix(a)
			return err == nil && l.Subnet.Contains(p.Addr())
		}) {
			diff("subnet", l.Subnet.String(), orNone(strings.Join(st.Addresses, ", ")))
		}
		if l.Gateway.IsValid() && st.Gateway != l.Gateway.String() {
			diff("gateway", l.Gateway.String(), orNone(st.Gateway))
		}
		if l.SpeedMbps > 0 && !st.Wireless && st.SpeedMbps < l.SpeedMbps {
			diff("speed", mbps(l.SpeedMbps), orNone(mbps(st.SpeedMbps)))
		}
		if l.Duplex != "" && st.Duplex != l.Duplex {
			diff("duplex", l.Duplex, orNone(st.Duplex))
		}
	}
}

func vlanText(v int) string {
	if v == 0 {
		return "untagged"
	}
	return strconv.Itoa(v)
}

// hearsOwn reports whether a scan heard the network its radio is associated
// with, by BSSID, or by name where the scan didn't say a BSSID.
func hearsOwn(aps []observedAP, link observedLink) bool {
	return slices.ContainsFunc(aps, func(ap observedAP) bool {
		if link.BSSID != "" && ap.BSSID != "" {
			return strings.EqualFold(ap.BSSID, link.BSSID)
		}
		return link.SSID != "" && ap.SSID == link.SSID
	})
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// checkNetworks compares the declared networks with how the last three
// scan rounds, from every sentinel, heard them, and finds names newly
// heard. Whether a network is heard at all is checkHeard's.
func checkNetworks(f *findings, doc Doc, scans []ScanRow, links []LinkRow, active map[uuid.UUID]bool, now time.Time) {
	read := readScans(scans, links)
	checkHeard(f, doc, read, active)

	type hearing struct {
		sentinel uuid.UUID
		iface    string
		ap       observedAP
	}
	var heardAll []hearing
	for _, s := range read {
		if s.at.Before(now.Add(-scanWindow)) {
			continue
		}
		for _, ap := range s.aps {
			heardAll = append(heardAll, hearing{s.sentinel, s.iface, ap})
		}
	}

	for _, n := range doc.Networks {
		key := n.SSID
		values := map[string]string{"security": n.Security, "fast roaming": offered(n.FT), "pmf": n.PMF}
		if len(n.Bands) > 0 {
			values["bands"] = bands(n.Bands)
		}
		if len(n.Channels) > 0 {
			values["channels"] = channelsText(n.Channels)
		}
		fields := slices.Sorted(maps.Keys(values))
		for _, field := range fields {
			f.declared[id(PartNetworks, key, field)] = values[field]
		}
		var heard []hearing
		for _, h := range heardAll {
			if h.ap.SSID == n.SSID {
				heard = append(heard, h)
			}
		}
		diff := func(h hearing, field, declared, observed string) {
			f.diffs = append(f.diffs, difference{part: PartNetworks, sentinel: h.sentinel, key: key, iface: h.iface,
				item: label(n.SSID), field: field, declared: declared, observed: observed})
		}

		if len(heard) == 0 {
			continue
		}
		for _, field := range fields {
			f.evaluated[id(PartNetworks, key, field)] = true
		}

		// Each field: the values heard that it doesn't declare, and the
		// newest sentinel to hear one.
		odd := func(field, declared string, value func(observedAP) (string, bool)) {
			var seen []string
			var by hearing
			for _, h := range heard {
				if v, bad := value(h.ap); bad {
					if !slices.Contains(seen, v) {
						seen = append(seen, v)
					}
					by = h
				}
			}
			if len(seen) > 0 {
				slices.Sort(seen)
				diff(by, field, declared, strings.Join(seen, ", "))
			}
		}
		odd("security", n.Security, func(ap observedAP) (string, bool) { return ap.Security, ap.Security != n.Security })
		odd("fast roaming", offered(n.FT), func(ap observedAP) (string, bool) { return offered(ap.FT), ap.FT != n.FT })
		odd("pmf", n.PMF, func(ap observedAP) (string, bool) { return ap.PMF, ap.PMF != n.PMF })
		if len(n.Bands) > 0 {
			odd("bands", bands(n.Bands), func(ap observedAP) (string, bool) {
				return ap.Band + " GHz", ap.Band != "" && !slices.Contains(n.Bands, ap.Band)
			})
		}
		if len(n.Channels) > 0 {
			odd("channels", channelsText(n.Channels), func(ap observedAP) (string, bool) {
				return strconv.Itoa(ap.Channel), ap.Channel != 0 && !slices.Contains(n.Channels, ap.Channel)
			})
		}
	}

	for _, h := range heardAll {
		known := slices.ContainsFunc(doc.Networks, func(n Network) bool { return n.SSID == h.ap.SSID }) || slices.Contains(doc.Neighbours, h.ap.SSID)
		if known || h.ap.SSID == "" || h.ap.SignalDBm < newNetworkSignal {
			continue
		}
		if !slices.ContainsFunc(f.news, func(n heardNew) bool { return n.ap.SSID == h.ap.SSID }) {
			f.news = append(f.news, heardNew(h))
		}
	}
}

// readScan is a scan as checkNetworks reads it.
type readScan struct {
	sentinel uuid.UUID
	iface    string
	at       time.Time
	aps      []observedAP
	// complete is whether it can say a network was not heard.
	complete bool
}

func (s readScan) hears(ssid string) bool {
	return slices.ContainsFunc(s.aps, func(ap observedAP) bool { return ap.SSID == ssid })
}

// readScans reads the scans, and which of them are complete.
//
// Anything a scan heard counts as heard. Only a scan that is complete can
// say a network was not heard, and a scan that lacks the network its own
// radio is associated with isn't: the radio plainly hears that one. That
// is how a Raspberry Pi's brcmfmac radio scanned on sentinels up to v0.2.0,
// returning nothing every time, and every declared network drifted to "not
// heard" (#75).
func readScans(scans []ScanRow, links []LinkRow) []readScan {
	associated := map[string]observedLink{}
	for _, l := range links {
		var st observedLink
		if json.Unmarshal(l.State, &st) == nil && (st.SSID != "" || st.BSSID != "") {
			associated[l.Sentinel.String()+"|"+l.Iface] = st
		}
	}

	var out []readScan
	for _, s := range scans {
		var aps []observedAP
		if json.Unmarshal(s.APs, &aps) != nil {
			continue
		}
		st, ok := associated[s.Sentinel.String()+"|"+s.Iface]
		out = append(out, readScan{sentinel: s.Sentinel, iface: s.Iface, at: s.At, aps: aps, complete: !ok || hearsOwn(aps, st)})
	}
	return out
}

// checkHeard holds each sentinel a network should be heard by to its own
// scans, so one that still hears it doesn't hide that another lost it.
// scans are unheardFor's, by time.
//
// Each radio is judged by the scans that say something about the network:
// the complete ones, and any that heard it. No radio hearing it in the
// window is drift; one hearing it in its last heardRounds scans is as
// declared. Anything between is no verdict: drift that is open stays open,
// and none opens.
func checkHeard(f *findings, doc Doc, scans []readScan, active map[uuid.UUID]bool) {
	for _, n := range doc.Networks {
		for _, sentinel := range n.HeardBy {
			if !active[sentinel] {
				continue
			}
			key := sentinel.String() + "/" + n.SSID
			field := id(PartNetworks, key, "heard")
			f.declared[field] = "heard"

			heard := map[string][]bool{}
			for _, s := range scans {
				if hears := s.hears(n.SSID); s.sentinel == sentinel && (hears || s.complete) {
					heard[s.iface] = append(heard[s.iface], hears)
				}
			}
			var judged string
			var once, steady bool
			for _, iface := range slices.Sorted(maps.Keys(heard)) {
				rounds := heard[iface]
				once = once || slices.Contains(rounds, true)
				if len(rounds) < heardRounds {
					continue
				}
				judged = iface
				steady = steady || !slices.Contains(rounds[len(rounds)-heardRounds:], false)
			}

			switch {
			case steady:
				f.evaluated[field] = true
			case judged != "" && !once:
				f.evaluated[field] = true
				f.diffs = append(f.diffs, difference{part: PartNetworks, sentinel: sentinel, key: key, iface: judged,
					item: label(n.SSID), field: "heard", declared: "heard", observed: "not heard in an hour"})
			}
		}
	}
}

func offered(ft bool) string {
	if ft {
		return "offered"
	}
	return "not offered"
}

func channelsText(cs []int) string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = strconv.Itoa(c)
	}
	return strings.Join(out, " ")
}

// probeThreshold is the threshold each probe metric is held to, and the
// field and name a person reads.
func probeThreshold(t Thresholds, metric string) (limit int, field, what, unit string, ok bool) {
	switch metric {
	case "probe.gw.ms":
		return t.GatewayMS, "slow", "gateway", "ms", true
	case "probe.gw.loss_pct":
		return t.GatewayLossPct, "loss", "gateway", "%", true
	case "probe.dns.ms":
		return t.DNSMS, "slow", "dns", "ms", true
	case "probe.dot.ms":
		return t.DoTMS, "slow", "dot", "ms", true
	case "probe.http.ms":
		return t.HTTPMS, "slow", "http", "ms", true
	}
	return 0, "", "", "", false
}

// checkProbes holds each probe series to its threshold: drift when its
// last five minute summaries are all over it.
func checkProbes(f *findings, t Thresholds, rows []ObservationRow, now time.Time) {
	type series struct {
		sentinel                   uuid.UUID
		iface, metric, target, key string
		means                      []float64
	}
	all := map[string]*series{}
	var order []string
	for _, r := range rows {
		limit, field, what, unit, ok := probeThreshold(t, r.Metric)
		if !ok || limit <= 0 {
			continue
		}
		key := r.Sentinel.String() + "/" + r.Iface + "/" + what + "/" + r.Target
		f.series[key] = true
		f.declared[id(PartThresholds, key, field)] = "at most " + strconv.Itoa(limit) + " " + unit
		if r.At.Before(now.Add(-time.Duration(slowFor)*time.Minute - 30*time.Second)) {
			continue
		}
		s := all[key+"|"+field]
		if s == nil {
			s = &series{sentinel: r.Sentinel, iface: r.Iface, metric: r.Metric, target: r.Target, key: key}
			all[key+"|"+field] = s
			order = append(order, key+"|"+field)
		}
		s.means = append(s.means, r.Mean)
	}

	for _, k := range order {
		s := all[k]
		limit, field, what, unit, _ := probeThreshold(t, s.metric)
		if len(s.means) < slowFor {
			continue
		}
		last := s.means[len(s.means)-slowFor:]
		f.evaluated[id(PartThresholds, s.key, field)] = true
		if slices.ContainsFunc(last, func(m float64) bool { return m <= float64(limit) }) {
			continue
		}
		item := what
		if s.target != "" && s.target != "gateway" {
			item += " " + s.target
		}
		lowest := slices.Min(last)
		f.diffs = append(f.diffs, difference{part: PartThresholds, sentinel: s.sentinel, key: s.key, iface: s.iface, target: s.target,
			item: item, field: field, declared: "at most " + strconv.Itoa(limit) + " " + unit,
			observed: fmt.Sprintf("over it for %d minutes, at least %.0f %s", slowFor, lowest, unit)})
	}
}
