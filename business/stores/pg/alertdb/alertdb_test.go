package alertdb_test

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	"errors"
	"log/slog"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg/alertdb"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/sentineldb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/mail"
	"github.com/jroedel/belfry/foundation/pgdb"
)

type fixture struct {
	t         *testing.T
	pool      *pgxpool.Pool
	users     *userbus.Business
	sites     *sitebus.Business
	mail      *mail.Recorder
	sentinels *sentinelbus.Business
	alerts    *alertbus.Business
	audit     *auditbus.Business
	now       time.Time
	owner     userbus.Person
	access    sitebus.Access
	site      sitebus.Site
}

func setup(t *testing.T) fixture {
	t.Helper()
	ctx := t.Context()

	pool := dbtest.Pool(t)
	log := slog.New(slog.DiscardHandler)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), "https://belfry.example.org")
	sentinels := sentinelbus.New(log, sentineldb.New(pool), audit, pgdb.Transactor(pool), sites.SiteProbes)

	rec := &mail.Recorder{}
	alerts := alertbus.New(log, alertdb.New(pool), audit, pgdb.Transactor(pool), rec, "https://belfry.example.org")
	alerts.UseAccess(sites.Access)
	f := fixture{t: t, pool: pool, users: users, sites: sites, mail: rec, sentinels: sentinels, audit: audit, alerts: alerts,
		now: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}

	const secret = "s"
	req, err := users.BootstrapRequest(ctx, f.now, secret, secret, "owner@example.org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if f.owner, _, _, err = users.SignInWithCode(ctx, f.now, "owner@example.org", req.Code, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := users.ClaimBootstrap(ctx, f.now, secret, secret, f.owner); err != nil {
		t.Fatal(err)
	}
	if f.access, err = sites.Access(ctx, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if f.site, err = sites.CreateSite(ctx, f.now, f.owner, f.access, sitebus.NewSite{Name: "Site A"}); err != nil {
		t.Fatal(err)
	}
	if err := sentinels.KeepPartitions(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	return f
}

// enrol enrols a sentinel called name at the site.
func (f fixture) enrol(name string) sentinelbus.Sentinel {
	f.t.Helper()
	code, _, err := f.sentinels.NewEnrolmentCode(f.t.Context(), f.now, f.owner, f.access, f.site.ID, name, sentinelbus.ProfilePi5)
	if err != nil {
		f.t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	s, _, err := f.sentinels.Enrol(f.t.Context(), f.now, wire.EnrolRequest{
		Code: code, SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// report has s send a batch of items at at.
func (f fixture) report(s sentinelbus.Sentinel, at time.Time, items ...wire.Item) {
	f.t.Helper()
	f.reportFailing(s, at, nil, items...)
}

// reportFailing is report from a sentinel that also says what is failing.
func (f fixture) reportFailing(s sentinelbus.Sentinel, at time.Time, failing []wire.FailingProbe, items ...wire.Item) {
	f.t.Helper()
	ctx := f.t.Context()
	cur, err := f.sentinels.Sentinel(ctx, f.access, f.site.ID, s.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	for i := range items {
		items[i].Seq = cur.LastSeq + int64(i) + 1
		items[i].Kind = "event"
	}
	b := wire.Batch{Protocol: wire.Protocol, Sentinel: cur.ID.String(), Version: "v0.1.1", Items: items, Failing: failing}
	if _, err := f.sentinels.Ingest(ctx, at, cur, b); err != nil {
		f.t.Fatal(err)
	}
}

// evaluate runs the engine at after past f.now and checks what it did.
func (f fixture) evaluate(after time.Duration, opened, cleared int) {
	f.t.Helper()
	o, c, err := f.alerts.Evaluate(f.t.Context(), f.now.Add(after))
	if err != nil || o != opened || c != cleared {
		f.t.Errorf("at +%v: opened %d, cleared %d, %v; want %d and %d", after, o, c, err, opened, cleared)
	}
}

func (f fixture) list() []alertbus.Alert {
	f.t.Helper()
	out, err := f.alerts.Alerts(f.t.Context(), f.now.Add(time.Hour), f.access, f.site.ID, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f fixture) verbs() map[string]int {
	f.t.Helper()
	entries, err := f.audit.List(f.t.Context(), auditbus.Filter{SiteID: f.site.ID})
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]int{}
	for _, e := range entries {
		out[e.Verb.String()]++
	}
	return out
}

func failing(at time.Time, iface, target, probe string) wire.Item {
	return wire.Item{At: at, Iface: iface, Target: target, Type: "probe.failing", Body: jsontext.Value(`{"probe":"` + probe + `"}`)}
}

// A probe alert waits for its minutes (the gateway's 5, the others' 10),
// opens once, and clears when the probe recovers.
func TestAProbeAlertWaitsAndClears(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")

	f.report(s, f.now,
		failing(f.now, "wlan0", "gateway", "gw"),
		failing(f.now, "eth0", "192.0.2.53", "dns"))

	for _, step := range []struct {
		at              time.Duration
		opened, cleared int
	}{{4 * time.Minute, 0, 0}, {5 * time.Minute, 1, 0}, {9 * time.Minute, 0, 0}, {10 * time.Minute, 1, 0}, {11 * time.Minute, 0, 0}} {
		f.report(s, f.now.Add(step.at)) // the heartbeat
		f.evaluate(step.at, step.opened, step.cleared)
	}

	got := f.list()
	if len(got) != 2 || got[0].SentinelName != "a-hall" || got[0].State() != alertbus.StateOpen ||
		got[0].Summary != "DNS failing to 192.0.2.53 on eth0" || got[1].Summary != "the gateway failing on wlan0" {
		t.Fatalf("alerts = %+v", got)
	}

	f.report(s, f.now.Add(12*time.Minute), wire.Item{At: f.now.Add(12 * time.Minute), Iface: "eth0", Target: "192.0.2.53", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"dns"}`)})
	f.evaluate(12*time.Minute, 0, 1)

	counts, err := f.alerts.OpenCounts(t.Context(), f.access)
	if err != nil || counts[f.site.ID] != 1 {
		t.Errorf("open counts = %v, %v; want 1", counts, err)
	}

	// The same probe failing again within 15 minutes of clearing is the
	// same alert, reopened, and counted as a flap (#79).
	f.report(s, f.now.Add(13*time.Minute), failing(f.now.Add(13*time.Minute), "eth0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(23*time.Minute))
	f.evaluate(23*time.Minute, 0, 0)
	got = f.list()
	if len(got) != 2 || got[0].State() != alertbus.StateOpen || got[0].Flaps != 1 || got[1].State() != alertbus.StateOpen {
		t.Fatalf("alerts = %+v; want the DNS alert reopened once, and the gateway's", got)
	}

	// Later than that, it is a new alert.
	f.report(s, f.now.Add(24*time.Minute), wire.Item{At: f.now.Add(24 * time.Minute), Iface: "eth0", Target: "192.0.2.53", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"dns"}`)})
	f.evaluate(24*time.Minute, 0, 1)
	f.report(s, f.now.Add(40*time.Minute), failing(f.now.Add(40*time.Minute), "eth0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(50*time.Minute))
	f.evaluate(50*time.Minute, 1, 0)
	if n := len(f.list()); n != 3 {
		t.Errorf("%d alerts; want 3", n)
	}
}

// A failure is measured up to when belfry last heard the sentinel, so a
// recovery still in its outbox doesn't leave an alert behind (#77).
func TestAProbeAlertWaitsForTheOutbox(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")

	f.report(s, f.now, failing(f.now, "wlan0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(8*time.Minute)) // the last batch before it goes quiet

	// Ten minutes after the failure, but belfry has heard only eight of
	// them, and the sentinel isn't offline yet.
	f.evaluate(11*time.Minute, 0, 0)

	// The outbox arrives, with the recovery from minute 9.
	f.report(s, f.now.Add(13*time.Minute), wire.Item{At: f.now.Add(9 * time.Minute), Iface: "wlan0", Target: "192.0.2.53", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"dns"}`)})
	f.evaluate(13*time.Minute, 0, 0)
	if n := len(f.list()); n != 0 {
		t.Errorf("%d alerts; want none", n)
	}

	// A failure that did last its ten minutes, as far as belfry heard,
	// still opens one.
	f.report(s, f.now.Add(14*time.Minute), failing(f.now.Add(14*time.Minute), "wlan0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(24*time.Minute))
	f.evaluate(24*time.Minute, 1, 0)
}

// A probe that failed with no route, and so on no interface, clears when
// it recovers on another; one stuck for days clears too (#76).
func TestAProbeFailingWithNoRouteClears(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")

	f.report(s, f.now, failing(f.now, "", "192.0.2.53", "dns"), failing(f.now, "", "198.51.100.53", "dns"))
	f.report(s, f.now.Add(10*time.Minute))
	f.evaluate(10*time.Minute, 2, 0)
	if got := f.list(); len(got) != 2 || got[0].Episode != "probe::dns:198.51.100.53" && got[0].Episode != "probe::dns:192.0.2.53" {
		t.Fatalf("alerts = %+v", got)
	}

	// Sentinels up to v0.2.0 report the recovery on the interface it
	// answered on. One target recovers; the other is still failing.
	f.report(s, f.now.Add(11*time.Minute), wire.Item{At: f.now.Add(11 * time.Minute), Iface: "wlan0", Target: "192.0.2.53", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"dns"}`)})
	f.evaluate(11*time.Minute, 0, 1)

	// Long after the day the sweep reads, the other's recovery still
	// clears it.
	later := 10 * 24 * time.Hour
	if err := f.sentinels.KeepPartitions(t.Context(), f.now.Add(later)); err != nil {
		t.Fatal(err)
	}
	f.report(s, f.now.Add(later), wire.Item{At: f.now.Add(later), Iface: "wlan0", Target: "198.51.100.53", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"dns"}`)})
	f.evaluate(later, 0, 1)
}

// A target taken off the site's list while it was failing never recovers:
// the sentinel says it stopped probing it, and its alert clears, also one
// whose failure named no interface (#76).
func TestAProbeNoLongerProbedClears(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	stopped := func(at time.Duration, target string) wire.Item {
		return wire.Item{At: f.now.Add(at), Iface: "wlan0", Target: target, Type: "probe.stopped",
			Body: jsontext.Value(`{"probe":"dns","why":"no longer a probe target"}`)}
	}

	f.report(s, f.now, failing(f.now, "wlan0", "192.0.2.53", "dns"), failing(f.now, "", "198.51.100.53", "dns"))
	f.report(s, f.now.Add(10*time.Minute))
	f.evaluate(10*time.Minute, 2, 0)

	f.report(s, f.now.Add(11*time.Minute), stopped(11*time.Minute, "192.0.2.53"))
	f.evaluate(11*time.Minute, 0, 1)
	f.report(s, f.now.Add(12*time.Minute), stopped(12*time.Minute, "198.51.100.53"))
	f.evaluate(12*time.Minute, 0, 1)
}

func failingDNS(since time.Time, iface, target string) wire.FailingProbe {
	return wire.FailingProbe{Probe: "dns", Target: target, Iface: iface, Since: since}
}

// A sentinel that crashed while a probe was failing never says it ended.
// Once it says what is failing now, that alert clears, and stays clear
// though the episode's last event is still probe.failing; a target that is
// failing keeps its alert.
func TestAnAlertFollowsWhatIsFailingNow(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now, failing(f.now, "wlan0", "192.0.2.53", "dns"), failing(f.now, "", "198.51.100.53", "dns"), failing(f.now, "wlan0", "203.0.113.53", "dns"))
	f.report(s, f.now.Add(10*time.Minute))
	f.evaluate(10*time.Minute, 3, 0)

	// Just restarted, it can't say yet.
	f.report(s, f.now.Add(20*time.Minute))
	f.evaluate(20*time.Minute, 0, 0)

	still := []wire.FailingProbe{failingDNS(f.now, "wlan0", "203.0.113.53")}
	f.reportFailing(s, f.now.Add(23*time.Minute), still)
	f.evaluate(23*time.Minute, 0, 2)
	for _, m := range []time.Duration{24, 25, 45} {
		f.reportFailing(s, f.now.Add(m*time.Minute), still)
		f.evaluate(m*time.Minute, 0, 0)
	}
	open := 0
	for _, a := range f.list() {
		if a.State() == alertbus.StateOpen {
			open++
		}
		if a.Flaps != 0 {
			t.Errorf("%s came back %d times", a.Episode, a.Flaps)
		}
	}
	if open != 1 {
		t.Errorf("%d alerts open; want the one still failing", open)
	}
}

// Silence proves nothing, and neither does a list older than the last
// batch: a belfry rolled back to before the list moves last_seen_at on and
// leaves the list behind.
func TestAStaleListClearsNothing(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.enrol("a-hall")
	f.report(s, f.now, failing(f.now, "wlan0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(10*time.Minute))
	f.evaluate(10*time.Minute, 1, 0)

	f.reportFailing(s, f.now.Add(11*time.Minute), []wire.FailingProbe{})
	if _, err := f.pool.Exec(ctx, "UPDATE sentinel SET last_seen_at = last_seen_at + interval '1 minute' WHERE id = $1", s.ID); err != nil {
		t.Fatal(err)
	}
	f.evaluate(12*time.Minute, 0, 0)

	f.reportFailing(s, f.now.Add(13*time.Minute), []wire.FailingProbe{})
	for _, m := range []time.Duration{16, 19} {
		if _, err := f.sentinels.Sweep(ctx, f.now.Add(m*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	// Offline: its own alert opens, and the probe's stays.
	f.evaluate(19*time.Minute, 1, 0)

	f.reportFailing(s, f.now.Add(20*time.Minute), []wire.FailingProbe{})
	f.evaluate(20*time.Minute, 0, 2)
}

// A gateway that has failed for longer than the day of events belfry reads
// still speaks for the DNS server behind it, and still opens an alert that
// is due; a failure not yet old enough waits.
func TestAFailureOlderThanADayIsStillKnown(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	since := f.now.Add(-30 * time.Hour)
	f.reportFailing(s, f.now, []wire.FailingProbe{
		{Probe: "gw", Target: "gateway", Iface: "wlan0", Since: since},
		failingDNS(since, "wlan0", "192.0.2.53"),
		failingDNS(f.now.Add(-time.Minute), "eth0", "192.0.2.54"),
	})
	f.evaluate(0, 1, 0)
	if got := f.list(); len(got) != 1 || got[0].Summary != "the gateway failing on wlan0" {
		t.Errorf("alerts = %+v; want the gateway's alone", got)
	}
}

// After days offline, the outbox arrives oldest first with the list of
// what is failing now: a failure in it that has since ended opens nothing.
func TestABacklogOpensNothingThatIsOver(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.reportFailing(s, f.now.Add(time.Hour), []wire.FailingProbe{}, failing(f.now, "wlan0", "192.0.2.53", "dns"))
	f.evaluate(time.Hour, 0, 0)
}

// An offline sentinel's alert is urgent when nothing else at the site is
// reporting, stays open when acknowledged, and clears when it is back.
func TestAnOfflineAlertIsUrgentAndClearsWhenBack(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.enrol("a-hall")
	f.report(s, f.now)

	for _, after := range []time.Duration{3 * time.Minute, 6 * time.Minute} {
		if _, err := f.sentinels.Sweep(ctx, f.now.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	f.evaluate(6*time.Minute, 1, 0)

	got := f.list()
	if len(got) != 1 || !got[0].Urgent || got[0].Rule != alertbus.RuleSentinelOffline {
		t.Fatalf("alerts = %+v", got)
	}
	id := got[0].ID

	// A viewer may see it but not acknowledge it; someone with no role at
	// the site doesn't find it.
	viewer := sitebus.Access{Roles: map[uuid.UUID]sitebus.Role{f.site.ID: sitebus.RoleViewer}}
	if err := f.alerts.Acknowledge(ctx, f.now, f.owner, viewer, f.site.ID, id); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer acknowledging = %v", err)
	}
	if err := f.alerts.Acknowledge(ctx, f.now, f.owner, sitebus.Access{}, f.site.ID, id); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a stranger acknowledging = %v", err)
	}
	if _, err := f.alerts.Alerts(ctx, f.now, sitebus.Access{}, f.site.ID, 0); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a stranger listing = %v", err)
	}

	at := f.now.Add(7 * time.Minute)
	for range 2 {
		if err := f.alerts.Acknowledge(ctx, at, f.owner, f.access, f.site.ID, id); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.list(); got[0].State() != alertbus.StateAcknowledged || got[0].AcknowledgedByLabel == "" || !got[0].AcknowledgedAt.Equal(at) {
		t.Errorf("after acknowledging: %+v", got[0])
	}
	if n := f.verbs()["alert.acknowledge"]; n != 1 {
		t.Errorf("%d alert.acknowledge entries; want 1", n)
	}

	f.report(s, f.now.Add(8*time.Minute))
	f.evaluate(8*time.Minute, 0, 1)
	if got := f.list(); got[0].State() != alertbus.StateCleared {
		t.Errorf("after it was back: %+v", got[0])
	}
}

// With another sentinel reporting, an offline alert isn't urgent; and a
// retired sentinel's alert clears.
func TestAnOfflineAlertWithCompanyAndRetirement(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	quiet, other := f.enrol("a-hall"), f.enrol("a-office")
	f.report(quiet, f.now)
	f.report(other, f.now)

	for _, after := range []time.Duration{3 * time.Minute, 6 * time.Minute} {
		f.report(other, f.now.Add(after))
		if _, err := f.sentinels.Sweep(ctx, f.now.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	f.evaluate(6*time.Minute, 1, 0)
	if got := f.list(); len(got) != 1 || got[0].Urgent || got[0].SentinelID != quiet.ID {
		t.Fatalf("alerts = %+v", got)
	}

	if _, err := f.pool.Exec(ctx, "UPDATE sentinel SET retired_at = $2 WHERE id = $1", quiet.ID, f.now.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.evaluate(7*time.Minute, 0, 1)
}

// A rollback opens one alert, which acknowledging clears; the same event
// read again the next minute doesn't open another.
func TestARollbackAlertClearsWhenAcknowledged(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.enrol("a-hall")
	f.report(s, f.now, wire.Item{At: f.now, Type: "sentinel.update_rolled_back", Body: jsontext.Value(`{"from":"v0.1.0","to":"v0.1.1"}`)})

	f.evaluate(time.Minute, 1, 0)
	got := f.list()
	if len(got) != 1 || got[0].Summary != "rolled back the update to v0.1.1; the site is held at v0.1.0" {
		t.Fatalf("alerts = %+v", got)
	}

	if err := f.alerts.Acknowledge(ctx, f.now.Add(2*time.Minute), f.owner, f.access, f.site.ID, got[0].ID); err != nil {
		t.Fatal(err)
	}
	if got := f.list(); got[0].State() != alertbus.StateCleared {
		t.Errorf("after acknowledging: %+v", got[0])
	}
	f.evaluate(3*time.Minute, 0, 0)
}

// Three failed joins within ten minutes open an alert; thirty quiet
// minutes clear it.
func TestAJoinFailureLoop(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	var items []wire.Item
	for _, m := range []int{0, 2, 4} {
		items = append(items, wire.Item{At: f.now.Add(time.Duration(m) * time.Minute), Iface: "wlan0", Type: "join.failed", Body: jsontext.Value(`{"phase":"auth"}`)})
	}
	f.report(s, f.now.Add(4*time.Minute), items[:2]...)
	f.evaluate(3*time.Minute, 0, 0)

	f.report(s, f.now.Add(4*time.Minute), items[2:]...)
	f.evaluate(5*time.Minute, 1, 0)
	if got := f.list(); len(got) != 1 || got[0].Summary != "joins failing on wlan0" || got[0].Episode != "joins:wlan0" {
		t.Fatalf("alerts = %+v", got)
	}

	f.evaluate(33*time.Minute, 0, 0)
	f.evaluate(34*time.Minute, 0, 1)
}

// A rule turned off opens nothing; the rules are checked, audited, kept
// to admins, and can go back to belfry's.
func TestRules(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	r, def, err := f.alerts.SiteRules(ctx, f.access, f.site.ID)
	if err != nil || !def || r != alertbus.DefaultRules() {
		t.Fatalf("rules = %+v, %v, %v", r, def, err)
	}

	off := alertbus.DefaultRules()
	off.Probe, off.Offline = false, false
	viewer := sitebus.Access{Roles: map[uuid.UUID]sitebus.Role{f.site.ID: sitebus.RoleViewer}}
	if err := f.alerts.SetRules(ctx, f.now, f.owner, viewer, f.site.ID, &off); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer setting rules = %v", err)
	}
	bad := off
	bad.GatewayMinutes = 0
	if err := f.alerts.SetRules(ctx, f.now, f.owner, f.access, f.site.ID, &bad); !errors.Is(err, alertbus.ErrInvalid) {
		t.Errorf("zero minutes = %v", err)
	}
	if err := f.alerts.SetRules(ctx, f.now, f.owner, f.access, f.site.ID, &off); err != nil {
		t.Fatal(err)
	}
	if r, def, _ := f.alerts.SiteRules(ctx, f.access, f.site.ID); def || r != off {
		t.Errorf("rules after setting = %+v, %v", r, def)
	}

	s := f.enrol("a-hall")
	f.report(s, f.now, failing(f.now, "eth0", "gateway", "gw"))
	f.report(s, f.now.Add(21*time.Minute)) // the heartbeat
	f.evaluate(20*time.Minute, 0, 0)

	if err := f.alerts.SetRules(ctx, f.now, f.owner, f.access, f.site.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, def, _ := f.alerts.SiteRules(ctx, f.access, f.site.ID); !def {
		t.Error("the rules didn't go back to belfry's")
	}
	f.evaluate(21*time.Minute, 1, 0)

	if n := f.verbs()["alert_rule.update"]; n != 2 {
		t.Errorf("%d alert_rule.update entries; want 2", n)
	}
}

// driftEvent writes a drift.* event as belfry's drift check does: belfry's
// own, at seq 0.
func (f fixture) driftEvent(s sentinelbus.Sentinel, at time.Time, typ, item, field, declared, observed, state string) {
	f.t.Helper()
	body := `{"item":"` + item + `","field":"` + field + `","declared":"` + declared + `","observed":"` + observed + `","state":"` + state + `","reason":"","version":1}`
	part := map[string]string{"drift.link": "links", "drift.network": "networks", "drift.probe": "thresholds"}[typ]
	if _, err := f.pool.Exec(f.t.Context(), `
		INSERT INTO event (sentinel_id, site_id, at, seq, iface, target, type, body, episode)
		VALUES ($1, $2, $3, 0, $4, '', $5, $6, $7)`,
		s.ID, f.site.ID, at, item, typ, []byte(body), "drift:"+part+":"+s.ID.String()+"/"+item+":"+field); err != nil {
		f.t.Fatal(err)
	}
}

// Drift alerts after 30 minutes; a wired link's speed alerts at once, by
// its own rule. Both clear when the drift does, and a site whose rules were
// saved before these rules existed gets them on.
func TestDriftAlerts(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	// A sentinel that has never reported isn't in use, and its alerts clear.
	f.report(s, f.now, wire.Item{At: f.now, Type: "sentinel.started"})

	f.driftEvent(s, f.now, "drift.link", "eth0", "vlan", "10", "20", "open")
	f.driftEvent(s, f.now, "drift.link", "eth1", "speed", "1000 Mbit/s", "100 Mbit/s", "open")

	f.evaluate(time.Minute, 1, 0)
	f.evaluate(29*time.Minute, 0, 0)
	f.evaluate(30*time.Minute, 1, 0)

	got := f.list()
	if len(got) != 2 {
		t.Fatalf("alerts = %+v", got)
	}
	summaries := map[alertbus.Rule]string{}
	for _, a := range got {
		summaries[a.Rule] = a.Summary
	}
	if summaries[alertbus.RuleWiredDegraded] != "wired link degraded: eth1 speed is 100 Mbit/s, declared 1000 Mbit/s" ||
		summaries[alertbus.RuleDrift] != "drift: eth0 vlan is 20, declared 10" {
		t.Errorf("summaries = %v", summaries)
	}

	f.driftEvent(s, f.now.Add(31*time.Minute), "drift.link", "eth0", "vlan", "10", "20", "cleared")
	f.evaluate(31*time.Minute, 0, 1)
	f.driftEvent(s, f.now.Add(32*time.Minute), "drift.link", "eth1", "speed", "1000 Mbit/s", "100 Mbit/s", "cleared")
	f.evaluate(32*time.Minute, 0, 1)

	// Rules saved before the drift rules: read with them on.
	if _, err := f.pool.Exec(t.Context(), `UPDATE site SET alert_rules = '{"offline":true,"probe":true,"gateway_minutes":5,"other_minutes":10,"rollback":true,"join":true,"join_count":3,"join_within_minutes":10,"join_clear_minutes":30}' WHERE id = $1`, f.site.ID); err != nil {
		t.Fatal(err)
	}
	r, def, err := f.alerts.SiteRules(t.Context(), f.access, f.site.ID)
	if err != nil || def || !r.Drift || r.DriftMinutes != 30 || !r.Wired {
		t.Errorf("older rules read as %+v, %v, %v", r, def, err)
	}

	// Turned off, a drift opens nothing.
	off := alertbus.DefaultRules()
	off.Drift, off.Wired = false, false
	if err := f.alerts.SetRules(t.Context(), f.now, f.owner, f.access, f.site.ID, &off); err != nil {
		t.Fatal(err)
	}
	f.driftEvent(s, f.now.Add(40*time.Minute), "drift.link", "eth0", "vlan", "10", "30", "open")
	f.driftEvent(s, f.now.Add(40*time.Minute), "drift.link", "eth1", "duplex", "full", "half", "open")
	f.evaluate(90*time.Minute, 0, 0)
}

// A stance still reported 2 minutes after its end is an alert, which
// clears once the sentinel reports it no more.
func TestAStanceThatDidntRevert(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now, wire.Item{At: f.now, Type: "sentinel.started"})

	until := f.now.Add(10 * time.Minute)
	if _, err := f.pool.Exec(t.Context(), `UPDATE sentinel SET reported_stance = $2 WHERE id = $1`, s.ID,
		`{"id":"s1","stance":"connect","until":"`+until.Format(time.RFC3339)+`"}`); err != nil {
		t.Fatal(err)
	}
	f.evaluate(11*time.Minute, 0, 0)
	f.evaluate(12*time.Minute, 1, 0)
	if got := f.list(); len(got) != 1 || got[0].Rule != alertbus.RuleStanceStuck || got[0].Episode != "stance:s1" ||
		got[0].Summary != "still running connect, which was to end at 2026-11-28 09:10 UTC" {
		t.Fatalf("alerts = %+v", got)
	}

	if _, err := f.pool.Exec(t.Context(), `UPDATE sentinel SET reported_stance = NULL WHERE id = $1`, s.ID); err != nil {
		t.Fatal(err)
	}
	f.evaluate(13*time.Minute, 0, 1)
}
