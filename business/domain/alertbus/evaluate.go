package alertbus

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"
)

// Evaluate opens and clears alerts by the rules, at now, and reports how
// many it opened and cleared. See the package's comment for why it reads
// state rather than following events.
func (b *Business) Evaluate(ctx context.Context, now time.Time) (opened, cleared int, err error) {
	stored, err := b.storer.SiteRules(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("reading the sites' alert rules: %w", err)
	}
	rulesOf := func(site uuid.UUID) Rules {
		if r, ok := stored[site]; ok {
			return r
		}
		return DefaultRules()
	}

	openList, err := b.storer.Open(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("reading the open alerts: %w", err)
	}
	open := map[string]Alert{}
	for _, a := range openList {
		open[key(a.Rule, a.SentinelID, a.Episode)] = a
	}

	e := evaluation{b: b, now: now, open: open, rulesOf: rulesOf}
	for _, step := range []func(context.Context) error{e.offline, e.probes, e.rollbacks, e.joins, e.drift, e.stanceStuck, e.ports} {
		if err := step(ctx); err != nil {
			e.errs = append(e.errs, err)
		}
	}
	return e.opened, e.cleared, errors.Join(e.errs...)
}

// evaluation is one run of Evaluate.
type evaluation struct {
	b       *Business
	now     time.Time
	open    map[string]Alert
	rulesOf func(uuid.UUID) Rules

	opened, cleared int
	errs            []error
}

// flapWindow is how soon after clearing an alert that would open again
// continues instead (docs/07, "Noise"), and how long its "cleared" mail
// waits to be sure it has (notify.go). A marginal link fails and recovers
// every few minutes; each of those was an alert of its own, and two mails.
const flapWindow = 15 * time.Minute

func (e *evaluation) raise(ctx context.Context, a Alert) {
	if _, ok := e.open[key(a.Rule, a.SentinelID, a.Episode)]; ok {
		return
	}
	if a.LastEventAt.IsZero() {
		a.LastEventAt = e.now
	}

	id, ok, err := e.b.storer.Reopen(ctx, a.Rule, a.SentinelID, a.Episode, e.now.Add(-flapWindow), a.LastEventAt)
	switch {
	case err != nil:
		e.errs = append(e.errs, fmt.Errorf("reopening an alert: %w", err))
		return
	case ok:
		a.ID = id
		e.open[key(a.Rule, a.SentinelID, a.Episode)] = a
		e.b.log.Info("an alert came back", "rule", a.Rule.String(), "sentinel", a.SentinelID.String(), "summary", a.Summary)
		return
	}

	a.ID = uuid.NewV7()
	a.OpenedAt = e.now
	ok, err = e.b.storer.OpenAlert(ctx, a)
	switch {
	case err != nil:
		e.errs = append(e.errs, fmt.Errorf("opening an alert: %w", err))
	case ok:
		e.opened++
		e.open[key(a.Rule, a.SentinelID, a.Episode)] = a
		e.b.log.Info("an alert opened", "rule", a.Rule.String(), "sentinel", a.SentinelID.String(), "summary", a.Summary)
	}
}

func (e *evaluation) clear(ctx context.Context, r Rule, sentinel uuid.UUID, episode string) {
	a, ok := e.open[key(r, sentinel, episode)]
	if !ok {
		return
	}
	if err := e.b.storer.Clear(ctx, a.ID, e.now); err != nil {
		e.errs = append(e.errs, fmt.Errorf("clearing an alert: %w", err))
		return
	}
	e.cleared++
	delete(e.open, key(r, sentinel, episode))
	e.b.log.Info("an alert cleared", "rule", r.String(), "sentinel", sentinel.String())
}

// offline: belfry said sentinel.offline; clears on sentinel.back. Urgent
// when no other sentinel at the site is reporting, since then nothing is
// watching it.
func (e *evaluation) offline(ctx context.Context) error {
	ss, err := e.b.storer.Sentinels(ctx)
	if err != nil {
		return fmt.Errorf("reading sentinels: %w", err)
	}
	reporting := map[uuid.UUID]int{}
	inUse := map[uuid.UUID]bool{}
	for _, s := range ss {
		inUse[s.ID] = true
		if s.Health == "reporting" {
			reporting[s.SiteID]++
		}
	}

	// A retired sentinel's alerts clear: nothing will end their episodes.
	for _, a := range e.open {
		if !inUse[a.SentinelID] {
			e.clear(ctx, a.Rule, a.SentinelID, a.Episode)
		}
	}

	for _, s := range ss {
		if s.Health != "offline" {
			e.clear(ctx, RuleSentinelOffline, s.ID, "sentinel")
			continue
		}
		if !e.rulesOf(s.SiteID).Offline {
			continue
		}
		e.raise(ctx, Alert{
			SiteID: s.SiteID, SentinelID: s.ID, SentinelName: s.Name, Rule: RuleSentinelOffline, Episode: "sentinel",
			Urgent:      reporting[s.SiteID] == 0,
			Summary:     "offline: not heard from since " + s.LastSeenAt.UTC().Format("2006-01-02 15:04") + " UTC",
			LastEventAt: s.LastSeenAt,
		})
	}
	return nil
}

// probes: a probe.failing episode lasting long enough; clears on
// probe.recovered, or on probe.stopped when the sentinel no longer probes
// the target.
//
// A reporting sentinel also says, in every batch, what is failing now, and
// that decides where the two differ: an episode it doesn't list is over,
// whatever its last event said. Events alone can lose an episode's end,
// when the sentinel crashes or loses power, and its alert then stayed open
// for good (#76). A sentinel that is silent, just started or too old to
// say changes nothing.
//
// How long it has lasted is measured up to when belfry last heard the
// sentinel, not up to now (#77). A sentinel whose link is poor stops
// reaching belfry for minutes at a time; its probes fail and recover on
// the box, and the recovery waits in its outbox. Measured up to now, the
// failure outlasted its minutes while belfry simply hadn't been told it
// was over, and an alert opened to clear a minute later when the outbox
// arrived: two mails for nothing. The outbox delivers oldest first, up to
// 500 items a batch, so the batch that brings belfry up to date brings the
// recovery with it. A sentinel that goes quiet for good is the offline
// rule's.
func (e *evaluation) probes(ctx context.Context) error {
	latest, err := e.b.storer.LatestInEpisodes(ctx, "probe:", e.now.Add(-24*time.Hour))
	if err != nil {
		return fmt.Errorf("reading probe episodes: %w", err)
	}
	ss, err := e.b.storer.Sentinels(ctx)
	if err != nil {
		return fmt.Errorf("reading sentinels: %w", err)
	}
	lastSeen := map[uuid.UUID]time.Time{}
	reporting := map[uuid.UUID]bool{}
	for _, s := range ss {
		lastSeen[s.ID] = s.LastSeenAt
		reporting[s.ID] = s.Health == "reporting"
	}
	lists := failingLists(ss)
	latest = append(latest, listedOnly(ss, lists, latest)...)

	gatewayFailing := map[string]bool{}
	for _, ev := range latest {
		if ev.Type == "probe.failing" && !lists.over(ev.SentinelID, ev.Episode) && bodyField(ev.Body, "probe") == "gw" {
			gatewayFailing[ev.SentinelID.String()+"|"+ev.Iface] = true
		}
	}

	for _, ev := range latest {
		if ev.Type != "probe.failing" || lists.over(ev.SentinelID, ev.Episode) {
			e.clear(ctx, RuleProbeFailing, ev.SentinelID, ev.Episode)
			continue
		}
		r := e.rulesOf(ev.SiteID)
		probe := bodyField(ev.Body, "probe")
		// One cause, one alert (docs/07, "Noise"). With the gateway
		// unanswered, DNS, DoT, HTTP and NTP over the same interface fail
		// because it does; with the sentinel silent or offline, the offline
		// rule speaks for it. Their failures stay in the events, and alert
		// on their own once the gateway answers or the sentinel is back.
		if !reporting[ev.SentinelID] || probe != "gw" && gatewayFailing[ev.SentinelID.String()+"|"+ev.Iface] {
			continue
		}
		after := time.Duration(r.OtherMinutes) * time.Minute
		if probe == "gw" {
			after = time.Duration(r.GatewayMinutes) * time.Minute
		}
		known := e.now
		if seen, ok := lastSeen[ev.SentinelID]; ok && seen.Before(known) {
			known = seen
		}
		if !r.Probe || known.Sub(ev.At) < after {
			continue
		}
		e.raise(ctx, Alert{
			SiteID: ev.SiteID, SentinelID: ev.SentinelID, SentinelName: ev.SentinelName, Rule: RuleProbeFailing,
			Episode: ev.Episode, Summary: probeSummary(ev, probe), LastEventAt: ev.At,
		})
	}
	for _, a := range e.open {
		if a.Rule == RuleProbeFailing && lists.over(a.SentinelID, a.Episode) {
			e.clear(ctx, RuleProbeFailing, a.SentinelID, a.Episode)
		}
	}
	return e.probesWithNoRoute(ctx, lists)
}

// failingNow is what each reporting sentinel that can say says is failing,
// by episode.
type failingNow map[uuid.UUID]map[string]bool

func failingLists(ss []SentinelState) failingNow {
	out := failingNow{}
	for _, s := range ss {
		if s.Health != "reporting" || s.Failing == nil {
			continue
		}
		out[s.ID] = map[string]bool{}
		for _, f := range s.Failing {
			out[s.ID][f.Episode] = true
		}
	}
	return out
}

// over reports whether the sentinel says the episode isn't failing now.
func (n failingNow) over(sentinel uuid.UUID, episode string) bool {
	list, says := n[sentinel]
	return says && !list[episode]
}

// listedOnly is a probe.failing for each episode a sentinel lists that has
// no event in latest: one failing for longer than the day latest reads.
func listedOnly(ss []SentinelState, lists failingNow, latest []Event) []Event {
	seen := map[string]bool{}
	for _, ev := range latest {
		seen[ev.SentinelID.String()+"|"+ev.Episode] = true
	}
	var out []Event
	for _, s := range ss {
		if lists[s.ID] == nil {
			continue
		}
		for _, f := range s.Failing {
			if seen[s.ID.String()+"|"+f.Episode] {
				continue
			}
			body, _ := json.Marshal(map[string]string{"probe": f.Probe})
			out = append(out, Event{SentinelID: s.ID, SiteID: s.SiteID, SentinelName: s.Name, Type: "probe.failing",
				Iface: f.Iface, Target: f.Target, Episode: f.Episode, Body: body, At: f.Since})
		}
	}
	return out
}

// probesWithNoRoute clears a probe alert whose failure named no interface
// once the probe has recovered, or stopped, on any interface since (#76).
//
// A probe that fails while the sentinel has no route at all names no
// interface: its episode is "probe::dns:192.0.2.53". Sentinels up to
// v0.2.0 reported its recovery on the interface it answered on,
// "probe:wlan0:dns:192.0.2.53", a different episode, so the alert waited
// for a recovery that would never come under its own key. Later sentinels
// name the failure's interface again, but those already in the field don't
// until they update, and the alerts already stuck have only that other
// episode's recovery to go by. It is looked for without the day's limit:
// they have been open for longer than a day. A sentinel that says what is
// failing now has already settled it.
func (e *evaluation) probesWithNoRoute(ctx context.Context, lists failingNow) error {
	var errs []error
	for _, a := range e.open {
		rest, ok := strings.CutPrefix(a.Episode, "probe::")
		if a.Rule != RuleProbeFailing || !ok || lists[a.SentinelID] != nil {
			continue
		}
		recovered, err := e.b.storer.RecoveredSince(ctx, a.SentinelID, ":"+rest, a.LastEventAt)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("reading a probe's recovery: %w", err))
		case recovered:
			e.clear(ctx, RuleProbeFailing, a.SentinelID, a.Episode)
		}
	}
	return errors.Join(errs...)
}

func probeSummary(ev Event, probe string) string {
	what := map[string]string{"gw": "the gateway", "dns": "DNS", "dot": "encrypted DNS", "http": "HTTP"}[probe]
	if what == "" {
		what = "a probe"
	}
	s := what + " failing"
	if ev.Target != "" && ev.Target != "gateway" {
		s += " to " + ev.Target
	}
	if ev.Iface != "" {
		s += " on " + ev.Iface
	}
	return s
}

// rollbacks: each sentinel.update_rolled_back of the last day, once; it
// clears when an admin acknowledges it.
func (e *evaluation) rollbacks(ctx context.Context) error {
	evs, err := e.b.storer.EventsOfType(ctx, []string{"sentinel.update_rolled_back"}, e.now.Add(-24*time.Hour))
	if err != nil {
		return fmt.Errorf("reading rollbacks: %w", err)
	}
	for _, ev := range evs {
		if !e.rulesOf(ev.SiteID).Rollback {
			continue
		}
		to := bodyField(ev.Body, "to")
		episode := "update:" + to
		if ever, err := e.b.storer.Ever(ctx, RuleUpdateRolledBack, ev.SentinelID, episode); err != nil || ever {
			continue
		}
		e.raise(ctx, Alert{
			SiteID: ev.SiteID, SentinelID: ev.SentinelID, SentinelName: ev.SentinelName, Rule: RuleUpdateRolledBack,
			Episode: episode, LastEventAt: ev.At,
			Summary: "rolled back the update to " + to + "; the site is held at " + bodyField(ev.Body, "from"),
		})
	}
	return nil
}

// joins: JoinCount or more failed joins on one interface within
// JoinWithinMinutes; clears after JoinClearMinutes without one. Read over
// the longest window any site uses.
func (e *evaluation) joins(ctx context.Context) error {
	window := 24 * time.Hour
	evs, err := e.b.storer.EventsOfType(ctx, []string{"join.failed", "join.disconnected"}, e.now.Add(-window))
	if err != nil {
		return fmt.Errorf("reading failed joins: %w", err)
	}

	type group struct {
		first     Event
		at        []time.Time
		latest    time.Time
		sentinel  uuid.UUID
		siteID    uuid.UUID
		iface     string
		episodeID string
	}
	groups := map[string]*group{}
	for _, ev := range evs {
		k := ev.SentinelID.String() + "|" + ev.Iface
		g := groups[k]
		if g == nil {
			g = &group{first: ev, sentinel: ev.SentinelID, siteID: ev.SiteID, iface: ev.Iface, episodeID: "joins:" + ev.Iface}
			groups[k] = g
		}
		g.at = append(g.at, ev.At)
		if ev.At.After(g.latest) {
			g.latest = ev.At
		}
	}

	for _, g := range groups {
		r := e.rulesOf(g.siteID)
		if e.now.Sub(g.latest) >= time.Duration(r.JoinClearMinutes)*time.Minute {
			e.clear(ctx, RuleJoinLoop, g.sentinel, g.episodeID)
			continue
		}
		recent := 0
		for _, at := range g.at {
			if e.now.Sub(at) <= time.Duration(r.JoinWithinMinutes)*time.Minute {
				recent++
			}
		}
		if !r.Join || recent < r.JoinCount {
			continue
		}
		e.raise(ctx, Alert{
			SiteID: g.siteID, SentinelID: g.sentinel, SentinelName: g.first.SentinelName, Rule: RuleJoinLoop,
			Episode: g.episodeID, LastEventAt: g.latest,
			Summary: "joins failing on " + g.iface,
		})
	}

	// An open join alert with no failed join left in the window has
	// cleared too.
	for _, a := range e.open {
		if a.Rule != RuleJoinLoop {
			continue
		}
		if _, ok := groups[a.SentinelID.String()+"|"+strings.TrimPrefix(a.Episode, "joins:")]; !ok {
			e.clear(ctx, RuleJoinLoop, a.SentinelID, a.Episode)
		}
	}
	return nil
}

// stuckGrace is how long after its end a stance may still be reported
// before it is one that didn't revert (docs/07): long enough for the batch
// that says it ended.
const stuckGrace = 2 * time.Minute

// stanceStuck: a reporting sentinel whose last batch still names an active
// stance 2 minutes after that stance's end. It clears once the sentinel
// reports that stance no more. The sentinel reverts by itself, so this
// means something on it is wrong; an offline sentinel is the offline
// rule's, not this one's.
func (e *evaluation) stanceStuck(ctx context.Context) error {
	ss, err := e.b.storer.Sentinels(ctx)
	if err != nil {
		return fmt.Errorf("reading sentinels: %w", err)
	}
	stuck := map[uuid.UUID]string{}
	for _, s := range ss {
		if s.StanceID == "" || s.Health != "reporting" || e.now.Sub(s.StanceUntil) < stuckGrace {
			continue
		}
		episode := "stance:" + s.StanceID
		stuck[s.ID] = episode
		if !e.rulesOf(s.SiteID).StanceStuck {
			continue
		}
		e.raise(ctx, Alert{
			SiteID: s.SiteID, SentinelID: s.ID, SentinelName: s.Name, Rule: RuleStanceStuck, Episode: episode,
			Summary:     "still running " + s.Stance + ", which was to end at " + s.StanceUntil.Format("2006-01-02 15:04") + " UTC",
			LastEventAt: s.LastSeenAt,
		})
	}
	for _, a := range e.open {
		if a.Rule == RuleStanceStuck && stuck[a.SentinelID] != a.Episode {
			e.clear(ctx, RuleStanceStuck, a.SentinelID, a.Episode)
		}
	}
	return nil
}

// drift: a drift.* episode whose newest event opened it, for
// DriftMinutes; a wired link's speed or duplex at once, by the wired rule.
// Both clear when the drift's clearing event is the newest. A drift that
// stays open past the day read here keeps its alert, since only that
// clearing event ends it.
func (e *evaluation) drift(ctx context.Context) error {
	latest, err := e.b.storer.LatestInEpisodes(ctx, "drift:", e.now.Add(-24*time.Hour))
	if err != nil {
		return fmt.Errorf("reading drift episodes: %w", err)
	}
	for _, ev := range latest {
		rule := RuleDrift
		field := bodyField(ev.Body, "field")
		switch {
		case ev.Type == "drift.link" && (field == "speed" || field == "duplex"):
			rule = RuleWiredDegraded
		case ev.Type == "drift.reachability":
			rule = RuleSegmentation
		}
		if bodyField(ev.Body, "state") != "open" {
			e.clear(ctx, rule, ev.SentinelID, ev.Episode)
			continue
		}

		r := e.rulesOf(ev.SiteID)
		switch {
		case rule == RuleWiredDegraded && !r.Wired, rule == RuleSegmentation && !r.Segmentation:
			continue
		case rule == RuleDrift && (!r.Drift || e.now.Sub(ev.At) < time.Duration(r.DriftMinutes)*time.Minute):
			continue
		}
		e.raise(ctx, Alert{
			SiteID: ev.SiteID, SentinelID: ev.SentinelID, SentinelName: ev.SentinelName, Rule: rule,
			Episode: ev.Episode, Summary: driftSummary(rule, ev), LastEventAt: ev.At,
			Urgent: rule == RuleSegmentation,
		})
	}
	return nil
}

// driftSummary says what differs: "drift: eth0 vlan is 20, declared 10".
// The item and what was observed came from a sentinel.
func driftSummary(r Rule, ev Event) string {
	what := "drift: "
	switch r {
	case RuleWiredDegraded:
		what = "wired link degraded: "
	case RuleSegmentation:
		what = "segmentation broken: "
	}
	return what + bodyField(ev.Body, "item") + " " + bodyField(ev.Body, "field") + " is " +
		bodyField(ev.Body, "observed") + ", declared " + bodyField(ev.Body, "declared")
}

// bodyField is one string field of an event's body, or "".
func bodyField(body []byte, name string) string {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	if s, ok := m[name].(string); ok {
		return s
	}
	return ""
}

// ports: each port.bpdu_seen of the last day on an interface whose BPDUs
// aren't declared expected, and each port.second_dhcp, raise a Port
// topology alert, which clears when an admin acknowledges it. One is
// raised once for each interface and root bridge, or interface and DHCP
// server: the sentinel says them again after a restart, and an admin who
// acknowledged one has seen it. A new root bridge, or another server, is
// news.
func (e *evaluation) ports(ctx context.Context) error {
	evs, err := e.b.storer.EventsOfType(ctx, []string{"port.bpdu_seen", "port.second_dhcp"}, e.now.Add(-24*time.Hour))
	if err != nil {
		return fmt.Errorf("reading what ports heard: %w", err)
	}
	for _, ev := range evs {
		if !e.rulesOf(ev.SiteID).Port {
			continue
		}
		var episode, summary string
		switch ev.Type {
		case "port.bpdu_seen":
			root := bodyField(ev.Body, "root")
			if e.b.expectsBPDUs != nil {
				expected, err := e.b.expectsBPDUs(ctx, ev.SiteID, ev.SentinelID, ev.Iface)
				if err != nil {
					return err
				}
				if expected {
					continue
				}
			}
			episode = "port:" + ev.Iface + ":bpdu:" + root
			summary = "BPDUs arriving on " + ev.Iface + ", where none are declared: root bridge " + root
		default:
			server := bodyField(ev.Body, "server")
			episode = "port:" + ev.Iface + ":dhcp:" + server
			summary = "a second DHCP server on " + ev.Iface + ": " + server + " answered, after " + bodyField(ev.Body, "first")
		}
		if ever, err := e.b.storer.Ever(ctx, RulePortTopology, ev.SentinelID, episode); err != nil || ever {
			continue
		}
		e.raise(ctx, Alert{
			SiteID: ev.SiteID, SentinelID: ev.SentinelID, SentinelName: ev.SentinelName, Rule: RulePortTopology,
			Episode: episode, LastEventAt: ev.At, Summary: summary,
		})
	}
	return nil
}
