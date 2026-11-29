package sentineldb_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/sentineldb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

type fixture struct {
	pool      *pgxpool.Pool
	users     *userbus.Business
	sites     *sitebus.Business
	sentinels *sentinelbus.Business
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

	f := fixture{pool: pool, users: users, sites: sites, sentinels: sentinels, audit: audit,
		now: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}

	const secret = "s"
	req, err := users.BootstrapRequest(ctx, f.now, secret, secret, "owner@example.org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	f.owner, _, _, err = users.SignInWithCode(ctx, f.now, "owner@example.org", req.Code, "")
	if err != nil {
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

type box struct {
	sentinel sentinelbus.Sentinel
	key      ed25519.PrivateKey
}

// enrol makes a code for name and enrols a sentinel with it.
func (f fixture) enrol(t *testing.T, name string) box {
	t.Helper()

	code, _, err := f.sentinels.NewEnrolmentCode(t.Context(), f.now, f.owner, f.access, f.site.ID, name, sentinelbus.ProfilePi5)
	if err != nil {
		t.Fatal(err)
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	s, answer, err := f.sentinels.Enrol(t.Context(), f.now, wire.EnrolRequest{
		Code: code, SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Sentinel != s.ID.String() || answer.Name != name || answer.Settings.BatchSeconds == 0 ||
		answer.Settings.Version == "" || answer.Settings.Probes.DNSName == "" {
		t.Errorf("the enrolment answer = %+v", answer)
	}
	return box{sentinel: s, key: priv}
}

func (b box) authenticate(t *testing.T, f fixture, body []byte) (sentinelbus.Sentinel, error) {
	t.Helper()
	header := wire.Sign(b.key, b.sentinel.ID.String(), f.now, "POST", wire.PathBatch, body)
	return f.sentinels.Authenticate(t.Context(), f.now, header, "POST", wire.PathBatch, body)
}

func (f fixture) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestACodeEnrolsOnce(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	code, _, err := f.sentinels.NewEnrolmentCode(ctx, f.now, f.owner, f.access, f.site.ID, "a-office", sentinelbus.ProfilePi5)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 9 || code[4] != '-' {
		t.Errorf("code %q is not XXXX-XXXX", code)
	}

	pub, _, _ := ed25519.GenerateKey(nil)
	req := wire.EnrolRequest{Code: "  " + code[:4] + " " + code[5:] + " ", SignKey: pub, SealKey: make([]byte, 32)}

	// Typed loosely, the code still works.
	s, _, err := f.sentinels.Enrol(ctx, f.now, req)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "a-office" || s.SiteID != f.site.ID || s.Profile != sentinelbus.ProfilePi5 {
		t.Errorf("enrolled %+v", s)
	}

	if _, _, err := f.sentinels.Enrol(ctx, f.now, req); !errors.Is(err, sentinelbus.ErrCode) {
		t.Errorf("a used code = %v; want ErrCode", err)
	}
	req.Code = "ABCD-EFGH"
	if _, _, err := f.sentinels.Enrol(ctx, f.now, req); !errors.Is(err, sentinelbus.ErrCode) {
		t.Errorf("a wrong code = %v; want ErrCode", err)
	}

	entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SentinelEnrol})
	if len(entries) != 1 || entries[0].Actor.Kind != auditbus.ActorSentinel {
		t.Errorf("sentinel.enrol entries = %+v", entries)
	}
}

func TestACodeExpiresAfterThirtyMinutes(t *testing.T) {
	f := setup(t)

	code, _, err := f.sentinels.NewEnrolmentCode(t.Context(), f.now, f.owner, f.access, f.site.ID, "a-hall", sentinelbus.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}

	pub, _, _ := ed25519.GenerateKey(nil)
	_, _, err = f.sentinels.Enrol(t.Context(), f.now.Add(30*time.Minute), wire.EnrolRequest{Code: code, SignKey: pub, SealKey: make([]byte, 32)})
	if !errors.Is(err, sentinelbus.ErrCode) {
		t.Errorf("a thirty-minute-old code = %v; want ErrCode", err)
	}
}

func TestNamesAndRoles(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.enrol(t, "a-office")

	if _, _, err := f.sentinels.NewEnrolmentCode(ctx, f.now, f.owner, f.access, f.site.ID, "a-office", sentinelbus.ProfilePi5); !errors.Is(err, sentinelbus.ErrNameTaken) {
		t.Errorf("a second a-office = %v; want ErrNameTaken", err)
	}
	for _, bad := range []string{"", "A-Office", "-a", "a_b", "a-office-that-is-far-too-long-to-be-a-name"} {
		if _, _, err := f.sentinels.NewEnrolmentCode(ctx, f.now, f.owner, f.access, f.site.ID, bad, sentinelbus.ProfilePi5); !errors.Is(err, sentinelbus.ErrInvalid) {
			t.Errorf("name %q = %v; want ErrInvalid", bad, err)
		}
	}

	_, token, err := f.sites.Invite(ctx, f.now, f.owner, f.access, f.site.ID, "viewer.a@example.org", sitebus.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	viewer, _ := f.users.EnsurePerson(ctx, f.now, "viewer.a@example.org", "")
	if _, err := f.sites.AcceptInvitation(ctx, f.now, viewer, token); err != nil {
		t.Fatal(err)
	}
	va, _ := f.sites.Access(ctx, viewer.ID)

	if _, _, err := f.sentinels.NewEnrolmentCode(ctx, f.now, viewer, va, f.site.ID, "a-hall", sentinelbus.ProfilePi5); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer asking for a code = %v; want ErrForbidden", err)
	}
	if list, err := f.sentinels.Sentinels(ctx, va, f.site.ID); err != nil || len(list) != 1 {
		t.Errorf("a viewer listing sentinels = %d, %v", len(list), err)
	}
}

func TestOnlyTheEnrolledKeySigns(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")
	body := []byte(`{}`)

	if s, err := b.authenticate(t, f, body); err != nil || s.ID != b.sentinel.ID {
		t.Fatalf("a good signature: %+v, %v", s, err)
	}

	_, stranger, _ := ed25519.GenerateKey(nil)
	forged := box{sentinel: b.sentinel, key: stranger}
	if _, err := forged.authenticate(t, f, body); !errors.Is(err, sentinelbus.ErrUnauthorized) {
		t.Errorf("another key = %v; want ErrUnauthorized", err)
	}

	if err := f.sentinels.Retire(t.Context(), f.now, f.owner, f.access, f.site.ID, b.sentinel.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := b.authenticate(t, f, body); !errors.Is(err, sentinelbus.ErrRetired) {
		t.Errorf("a retired sentinel = %v; want ErrRetired", err)
	}
	// Only its own key learns that it was retired.
	if _, err := forged.authenticate(t, f, body); !errors.Is(err, sentinelbus.ErrUnauthorized) {
		t.Errorf("another key, after retirement = %v; want ErrUnauthorized", err)
	}

	// Retiring frees the name.
	f.enrol(t, "a-office")
}

func batch(s sentinelbus.Sentinel, items ...wire.Item) wire.Batch {
	return wire.Batch{Protocol: wire.Protocol, Sentinel: s.ID.String(), Version: "v0.1.1", Items: items}
}

func TestABatchIsStoredOnce(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-office")
	at := f.now.Add(-time.Minute)

	items := []wire.Item{
		{Seq: 1, Kind: "observation", At: at, Iface: "wlan0", Metric: "wifi.rssi_dbm", Stance: "passive", N: 6, Min: -71, Max: -64, Mean: -67.5, Last: -66},
		{Seq: 2, Kind: "event", At: at, Iface: "wlan0", Type: "join.disconnected", Body: jsontext.Value(`{"reason":3}`)},
		{Seq: 3, Kind: "log", At: at, Source: "wpa_supplicant", Line: "wlan0: CTRL-EVENT-DISCONNECTED reason=3\x00"},
		{Seq: 4, Kind: "link", At: at, Iface: "wlan0", State: jsontext.Value(`{"ssid":"HOME-MAIN"}`)},
		{Seq: 5, Kind: "scan", At: at, Iface: "wlan0", APs: jsontext.Value(`[]`)},
		{Seq: 6, Kind: "telepathy", At: at},
		{Seq: 7, Kind: "event", At: f.now.AddDate(-1, 0, 0), Type: "join.ok"},
		{Seq: 8, Kind: "event", At: at, Type: "x", Body: jsontext.Value(`{"s":"\u0000"}`)}, // kept, without the NUL
	}

	res, err := f.sentinels.Ingest(ctx, f.now, b.sentinel, batch(b.sentinel, items...))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stored != 8 || res.New != 6 || res.Dropped != 2 {
		t.Errorf("first send = %+v; want stored 8, 6 new, 2 dropped", res)
	}

	// The same batch again, as after a timeout, changes nothing.
	res, err = f.sentinels.Ingest(ctx, f.now, b.sentinel, batch(b.sentinel, items...))
	if err != nil || res.Stored != 8 || res.Repeats != 8 || res.New != 0 {
		t.Errorf("a resend = %+v, %v; want 8 repeats", res, err)
	}

	for table, want := range map[string]int{"observation": 1, "event": 2, "log_line": 1, "link": 1, "scan": 1} {
		if got := f.count(t, table); got != want {
			t.Errorf("%s has %d rows; want %d", table, got, want)
		}
	}

	// A heartbeat is an empty batch, and still records the sentinel as seen.
	if res, err := f.sentinels.Ingest(ctx, f.now.Add(time.Minute), b.sentinel, batch(b.sentinel)); err != nil || res.Stored != 8 {
		t.Errorf("a heartbeat = %+v, %v", res, err)
	}

	list, _ := f.sentinels.Sentinels(ctx, f.access, f.site.ID)
	if len(list) != 1 || list[0].LastSeq != 8 || list[0].Version != "v0.1.1" || !list[0].LastSeenAt.Equal(f.now.Add(time.Minute)) {
		t.Errorf("the sentinel after its batches = %+v", list)
	}
}

// A hidden network that names itself in NUL bytes once cost a v0.1.0
// sentinel every scan it sent: belfry refused the whole item, because
// jsonb can't hold a NUL. The NULs are taken out instead, and the rest of
// the document is kept as the sentinel wrote it.
func TestANULIsTakenOutOfAScan(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")
	at := f.now.Add(-time.Minute)

	aps := `[{"ssid":"a-hall","bssid":"00:00:5e:00:53:01","signal_dbm":-48},` +
		`{"ssid":"\u0000\u0000\u0000\u0000","bssid":"00:00:5e:00:53:02","signal_dbm":-71},` +
		`{"ssid":"a-office\u0000","bssid":"00:00:5e:00:53:03","signal_dbm":-80}]`
	res, err := f.sentinels.Ingest(t.Context(), f.now, b.sentinel, batch(b.sentinel,
		wire.Item{Seq: 1, Kind: "scan", At: at, Iface: "wlan0", APs: jsontext.Value(aps)}))
	if err != nil || res.New != 1 || res.Dropped != 0 {
		t.Fatalf("a scan with a hidden network = %+v, %v; want it kept", res, err)
	}

	var ssids []string
	if err := f.pool.QueryRow(t.Context(), "SELECT array_agg(ap->>'ssid' ORDER BY ap->>'bssid') FROM scan, jsonb_array_elements(aps) ap").Scan(&ssids); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a-hall", "", "a-office"}; !slices.Equal(ssids, want) {
		t.Errorf("the stored names = %q; want %q", ssids, want)
	}
}

// v0.1.0 sentinels left out an empty aps or state (json/v2's omitempty),
// so a scan that heard nothing and an interface that went away arrived
// with no document. They are kept as [] and {}.
func TestAMissingScanListOrLinkStateIsKeptEmpty(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")
	at := f.now.Add(-time.Minute)

	res, err := f.sentinels.Ingest(t.Context(), f.now, b.sentinel, batch(b.sentinel,
		wire.Item{Seq: 1, Kind: "scan", At: at, Iface: "wlan0"},
		wire.Item{Seq: 2, Kind: "link", At: at, Iface: "wlan1"}))
	if err != nil || res.New != 2 || res.Dropped != 0 {
		t.Fatalf("an empty scan and a gone link = %+v, %v; want both kept", res, err)
	}

	var aps, state string
	if err := f.pool.QueryRow(t.Context(), "SELECT (SELECT aps::text FROM scan), (SELECT state::text FROM link)").Scan(&aps, &state); err != nil {
		t.Fatal(err)
	}
	if aps != "[]" || state != "{}" {
		t.Errorf("stored aps %s and state %s; want [] and {}", aps, state)
	}
}

// What a sentinel says its interfaces can do is kept, cleaned, until it
// says again; a batch that doesn't say leaves it alone.
func TestCapabilitiesAreKeptUntilSaidAgain(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")
	ctx := t.Context()

	read := func() []wire.Capability {
		t.Helper()
		s, err := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s.Capabilities
	}
	if c := read(); c != nil {
		t.Fatalf("before any were said: %+v", c)
	}

	said := batch(b.sentinel)
	said.Capabilities = []wire.Capability{
		{Iface: "wlan0", Wireless: true, Bands: []string{"6", "2.4", "60"}, Monitor: true},
		{Iface: "eth0", VLAN: true},
		{Iface: ""},
	}
	if _, err := f.sentinels.Ingest(ctx, f.now, b.sentinel, said); err != nil {
		t.Fatal(err)
	}
	want := []wire.Capability{{Iface: "wlan0", Wireless: true, Bands: []string{"2.4", "6"}, Monitor: true}, {Iface: "eth0", VLAN: true}}
	if c := read(); len(c) != 2 || c[0].Iface != want[0].Iface || !slices.Equal(c[0].Bands, want[0].Bands) || !c[0].Monitor || c[1].Iface != "eth0" || !c[1].VLAN {
		t.Errorf("kept %+v; want %+v", c, want)
	}

	if _, err := f.sentinels.Ingest(ctx, f.now, b.sentinel, batch(b.sentinel)); err != nil {
		t.Fatal(err)
	}
	if c := read(); len(c) != 2 {
		t.Errorf("after a batch that doesn't say: %+v", c)
	}

	none := batch(b.sentinel)
	none.Capabilities = []wire.Capability{}
	if _, err := f.sentinels.Ingest(ctx, f.now, b.sentinel, none); err != nil {
		t.Fatal(err)
	}
	if c := read(); c == nil || len(c) != 0 {
		t.Errorf("after saying none: %+v; want an empty list, not nil", c)
	}
}

func TestABatchMakesAMissingPartition(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")

	// Two months on, with nothing having made that month's partitions.
	later := f.now.AddDate(0, 2, 0)
	res, err := f.sentinels.Ingest(t.Context(), later, b.sentinel, batch(b.sentinel,
		wire.Item{Seq: 1, Kind: "log", At: later, Line: "hello"}))
	if err != nil || res.New != 1 {
		t.Fatalf("a batch in an unmade month = %+v, %v", res, err)
	}
}

func TestABatchMustBeItsSignersOwn(t *testing.T) {
	f := setup(t)
	a, other := f.enrol(t, "a-office"), f.enrol(t, "a-hall")

	if _, err := f.sentinels.Ingest(t.Context(), f.now, a.sentinel, batch(other.sentinel)); !errors.Is(err, sentinelbus.ErrInvalid) {
		t.Errorf("a batch naming another sentinel = %v; want ErrInvalid", err)
	}
}

func TestAnOldProtocolIsAHeartbeatOnly(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")

	old := batch(b.sentinel, wire.Item{Seq: 1, Kind: "log", At: f.now, Line: "hello"})
	old.Protocol = wire.Protocol - 2

	res, err := f.sentinels.Ingest(t.Context(), f.now, b.sentinel, old)
	if !errors.Is(err, sentinelbus.ErrProtocol) || res.Stored != 0 {
		t.Errorf("an old protocol = %+v, %v; want ErrProtocol and nothing stored", res, err)
	}
	if f.count(t, "log_line") != 0 {
		t.Error("an old protocol's items were stored")
	}
}

// One item Postgres won't take is dropped and acknowledged; the rest of the
// batch is kept, so it can't hold up the sentinel's outbox.
func TestARefusedItemDoesntBlockTheBatch(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")
	at := f.now.Add(-time.Minute)

	res, err := f.sentinels.Ingest(t.Context(), f.now, b.sentinel, batch(b.sentinel,
		wire.Item{Seq: 1, Kind: "log", At: at, Line: "before"},
		wire.Item{Seq: 2, Kind: "scan", At: at, Iface: "wlan0", APs: jsontext.Value(`[{"signal_dbm":1e999999}]`)},
		wire.Item{Seq: 3, Kind: "log", At: at, Line: "after"},
	))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stored != 3 || res.New != 2 || res.Dropped != 1 {
		t.Errorf("a batch with a number beyond Postgres's range = %+v; want 2 stored, 1 dropped, all acknowledged", res)
	}
	if n := f.count(t, "log_line"); n != 2 {
		t.Errorf("%d log lines; want both", n)
	}
}

// A belfry first started early in a month still takes an item stamped late
// in the month before.
func TestPartitionsCoverTheMonthBefore(t *testing.T) {
	f := setup(t)
	b := f.enrol(t, "a-office")

	start := time.Date(2027, 3, 3, 9, 0, 0, 0, time.UTC)
	if err := f.sentinels.KeepPartitions(t.Context(), start); err != nil {
		t.Fatal(err)
	}

	res, err := f.sentinels.Ingest(t.Context(), start, b.sentinel, batch(b.sentinel,
		wire.Item{Seq: 1, Kind: "log", At: time.Date(2027, 2, 20, 12, 0, 0, 0, time.UTC), Line: "from February"}))
	if err != nil || res.New != 1 {
		t.Errorf("an item from 20 February, on 3 March = %+v, %v", res, err)
	}
}

func TestSettingsFollowTheSitesProbeTargets(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	before, err := f.sentinels.Settings(ctx, f.site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := f.sentinels.Settings(ctx, f.site.ID); again.Version != before.Version {
		t.Errorf("the same settings were named %s, then %s", before.Version, again.Version)
	}

	own := before.Probes
	own.NTP = []string{"time.example.org"}
	if err := f.sites.SetProbes(ctx, f.now, f.owner, f.access, f.site.ID, &own); err != nil {
		t.Fatal(err)
	}

	after, err := f.sentinels.Settings(ctx, f.site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Version == before.Version || !slices.Equal(after.Probes.NTP, own.NTP) {
		t.Errorf("after a change the settings are %+v, before %+v", after, before)
	}
}

func TestASettingsUpdateIsSentUntilAnswered(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.enrol(t, "a-office")

	current := func() sentinelbus.Sentinel {
		t.Helper()
		list, err := f.sentinels.Sentinels(ctx, f.access, f.site.ID)
		if err != nil || len(list) != 1 {
			t.Fatalf("Sentinels = %v, %v", list, err)
		}
		return list[0]
	}

	if cmds, err := f.sentinels.Commands(ctx, current()); err != nil || len(cmds) != 0 {
		t.Fatalf("a new sentinel's commands = %v, %v; want none", cmds, err)
	}

	own := sitebus.DefaultProbes("")
	own.DNS = []string{"192.0.2.53"}
	if err := f.sites.SetProbes(ctx, f.now, f.owner, f.access, f.site.ID, &own); err != nil {
		t.Fatal(err)
	}

	cmds, err := f.sentinels.Commands(ctx, current())
	if err != nil || len(cmds) != 1 {
		t.Fatalf("after a change the commands = %v, %v; want one", cmds, err)
	}

	// Answers it doesn't recognise change nothing; a refusal counts as an
	// answer, so the same settings aren't sent every minute.
	if err := f.sentinels.Ack(ctx, time.Now(), current(), []wire.Ack{{ID: "stance-1", Outcome: wire.OutcomeDone}}); err != nil {
		t.Fatal(err)
	}
	if again, _ := f.sentinels.Commands(ctx, current()); len(again) != 1 {
		t.Errorf("after an unrelated answer the commands = %v, want the update still", again)
	}
	if err := f.sentinels.Ack(ctx, time.Now(), current(), []wire.Ack{{ID: cmds[0].ID, Outcome: wire.OutcomeRefused, Reason: "test"}}); err != nil {
		t.Fatal(err)
	}
	if after, _ := f.sentinels.Commands(ctx, current()); len(after) != 0 {
		t.Errorf("after a refusal the commands = %v, want none", after)
	}

	if err := f.sentinels.Ack(ctx, time.Now(), current(), make([]wire.Ack, 101)); !errors.Is(err, sentinelbus.ErrInvalid) {
		t.Errorf("101 answers = %v, want ErrInvalid", err)
	}
}

func TestAProbesTargetIsKept(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-office")
	at := f.now.Add(-time.Minute)

	items := []wire.Item{
		{Seq: 1, Kind: "observation", At: at, Iface: "wlan0", Target: "1.1.1.1", Metric: "probe.dns.ms", Stance: "passive", N: 1, Min: 14, Max: 14, Mean: 14, Last: 14},
		{Seq: 2, Kind: "observation", At: at, Iface: "wlan0", Target: "192.0.2.53", Metric: "probe.dns.ms", Stance: "passive", N: 1, Min: 3, Max: 3, Mean: 3, Last: 3},
		{Seq: 3, Kind: "event", At: at, Iface: "wlan0", Target: "192.0.2.53", Type: "probe.failing", Body: jsontext.Value(`{"probe":"dns"}`)},
	}
	if _, err := f.sentinels.Ingest(ctx, f.now, b.sentinel, batch(b.sentinel, items...)); err != nil {
		t.Fatal(err)
	}

	r, err := f.sentinels.Report(ctx, f.now, b.sentinel)
	if err != nil {
		t.Fatal(err)
	}

	// One metric per target, not one for the two together.
	targets := map[string]float64{}
	for _, m := range r.Metrics {
		if m.Metric == "probe.dns.ms" {
			targets[m.Target] = m.Last
		}
	}
	if len(targets) != 2 || targets["1.1.1.1"] != 14 || targets["192.0.2.53"] != 3 {
		t.Errorf("probe.dns.ms by target = %v", targets)
	}
	if len(r.Events) != 1 || r.Events[0].Target != "192.0.2.53" {
		t.Errorf("events = %+v", r.Events)
	}
}

// An uninstall is asked for by an admin, sent until answered, and retires
// the sentinel when it is done, each step audited with who did it.
func TestAnUninstallIsSentAndRetiresOnAnswer(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-office")

	current := func() sentinelbus.Sentinel {
		t.Helper()
		s, err := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	_, token, err := f.sites.Invite(ctx, f.now, f.owner, f.access, f.site.ID, "viewer.a@example.org", sitebus.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	viewer, _ := f.users.EnsurePerson(ctx, f.now, "viewer.a@example.org", "")
	if _, err := f.sites.AcceptInvitation(ctx, f.now, viewer, token); err != nil {
		t.Fatal(err)
	}
	va, _ := f.sites.Access(ctx, viewer.ID)
	if err := f.sentinels.RequestUninstall(ctx, f.now, viewer, va, f.site.ID, b.sentinel.ID); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer asking for an uninstall = %v; want ErrForbidden", err)
	}

	for range 2 {
		if err := f.sentinels.RequestUninstall(ctx, f.now, f.owner, f.access, f.site.ID, b.sentinel.ID); err != nil {
			t.Fatal(err)
		}
	}
	if current().UninstallRequestedAt.IsZero() {
		t.Error("the request wasn't kept")
	}
	if asked, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SentinelUninstall}); len(asked) != 1 || asked[0].Actor.ID != f.owner.ID.String() {
		t.Errorf("asking twice was audited as %+v; want once, by the owner", asked)
	}

	cmds, err := f.sentinels.Commands(ctx, current())
	if err != nil || len(cmds) != 1 || !cmds[0].Kind.Equal(wire.CommandUninstall) {
		t.Fatalf("commands = %v, %v; want the uninstall alone", cmds, err)
	}

	// Refused, it stays asked for.
	if err := f.sentinels.Ack(ctx, f.now, current(), []wire.Ack{{ID: cmds[0].ID, Outcome: wire.OutcomeRefused, Reason: "test"}}); err != nil {
		t.Fatal(err)
	}
	if !current().RetiredAt.IsZero() {
		t.Fatal("a refused uninstall retired the sentinel")
	}

	if err := f.sentinels.Ack(ctx, f.now, current(), []wire.Ack{{ID: cmds[0].ID, Outcome: wire.OutcomeDone}}); err != nil {
		t.Fatal(err)
	}
	if current().RetiredAt.IsZero() {
		t.Fatal("a done uninstall didn't retire the sentinel")
	}
	retired, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SentinelRetire})
	if len(retired) != 1 || retired[0].Actor.Kind != auditbus.ActorSentinel || retired[0].Reason == "" {
		t.Errorf("the retirement was audited as %+v; want the sentinel, with why", retired)
	}
	if _, err := b.authenticate(t, f, []byte(`{}`)); !errors.Is(err, sentinelbus.ErrRetired) {
		t.Errorf("after uninstalling = %v; want ErrRetired", err)
	}
	if err := f.sentinels.RequestUninstall(ctx, f.now, f.owner, f.access, f.site.ID, b.sentinel.ID); !errors.Is(err, sentinelbus.ErrInvalid) {
		t.Errorf("uninstalling a retired sentinel = %v; want ErrInvalid", err)
	}
}

// Uninstalled on its machine, a sentinel says goodbye and is retired.
func TestGoodbyeRetires(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-office")

	s, err := b.authenticate(t, f, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sentinels.Goodbye(ctx, f.now, s); err != nil {
		t.Fatal(err)
	}
	if _, err := b.authenticate(t, f, []byte(`{}`)); !errors.Is(err, sentinelbus.ErrRetired) {
		t.Errorf("after goodbye = %v; want ErrRetired", err)
	}
	if err := f.sentinels.Goodbye(ctx, f.now, s); err != nil {
		t.Errorf("goodbye twice = %v", err)
	}
	if retired, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SentinelRetire}); len(retired) != 1 || retired[0].Actor.Kind != auditbus.ActorSentinel {
		t.Errorf("goodbye was audited as %+v", retired)
	}
}

// A site's hold rides in its sentinels' settings: setting it changes their
// version, so each gets a settings.update. A sentinel rolling an update
// back holds the site at the version it went back to.
func TestTheUpdateHold(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.sentinels.UseUpdateHold(f.sites.SiteHold)
	f.sentinels.OnRolledBack(func(ctx context.Context, siteID uuid.UUID, sentinel, from, to string) {
		if err := f.sites.HoldAfterRollback(ctx, siteID, sentinel, from, to); err != nil {
			t.Error(err)
		}
	})
	b := f.enrol(t, "a-office")

	before, _ := f.sentinels.Settings(ctx, f.site.ID)
	if before.UpdateHold != "" {
		t.Fatalf("a new site holds at %q", before.UpdateHold)
	}

	if err := f.sites.SetHold(ctx, f.now, f.owner, f.access, f.site.ID, "0.3"); !errors.Is(err, sitebus.ErrInvalid) {
		t.Errorf("a hold that isn't a version = %v; want ErrInvalid", err)
	}
	if err := f.sites.SetHold(ctx, f.now, f.owner, f.access, f.site.ID, "v0.3.0"); err != nil {
		t.Fatal(err)
	}
	held, _ := f.sentinels.Settings(ctx, f.site.ID)
	if held.UpdateHold != "v0.3.0" || held.Version == before.Version {
		t.Errorf("held settings = %+v; want the hold, and a new version", held)
	}

	// A rollback from v0.2.0 to v0.2.1 holds lower; one above the hold
	// leaves it.
	report := func(from, to string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"from": from, "to": to})
		cur, _ := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID)
		item := wire.Item{Seq: cur.LastSeq + 1, Kind: "event", At: f.now, Type: "sentinel.update_rolled_back", Body: body}
		if _, err := f.sentinels.Ingest(ctx, f.now, cur, batch(cur, item)); err != nil {
			t.Fatal(err)
		}
	}
	report("v0.4.0", "v0.4.1")
	if hold, _ := f.sites.SiteHold(ctx, f.site.ID); hold != "v0.3.0" {
		t.Errorf("a rollback above the hold made it %q", hold)
	}
	report("v0.2.0", "v0.2.1")
	if hold, _ := f.sites.SiteHold(ctx, f.site.ID); hold != "v0.2.0" {
		t.Errorf("after a rollback from v0.2.0, the hold is %q", hold)
	}
	entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SiteUpdate})
	var byBelfry int
	for _, e := range entries {
		if e.Actor.Kind == auditbus.ActorBelfry {
			byBelfry++
		}
	}
	if byBelfry != 1 {
		t.Errorf("belfry's holds audited %d times; want once", byBelfry)
	}

	if err := f.sites.SetHold(ctx, f.now, f.owner, f.access, f.site.ID, ""); err != nil {
		t.Fatal(err)
	}
	if after, _ := f.sentinels.Settings(ctx, f.site.ID); after.UpdateHold != "" || after.Version != before.Version {
		t.Errorf("lifting the hold left %+v", after)
	}
}

// Check for updates now is an update.check, sent until the sentinel
// answers it.
func TestAnUpdateCheckIsSentUntilAnswered(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-office")
	current := func() sentinelbus.Sentinel {
		s, _ := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID)
		return s
	}
	hasCheck := func() (string, bool) {
		cmds, err := f.sentinels.Commands(ctx, current())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cmds {
			if c.Kind.Equal(wire.CommandUpdateCheck) {
				return c.ID, true
			}
		}
		return "", false
	}

	if _, ok := hasCheck(); ok {
		t.Fatal("an update.check nobody asked for")
	}
	if err := f.sentinels.RequestUpdateCheck(ctx, f.now, f.owner, f.access, f.site.ID, b.sentinel.ID); err != nil {
		t.Fatal(err)
	}
	id, ok := hasCheck()
	if !ok {
		t.Fatal("no update.check after asking")
	}
	if _, ok := hasCheck(); !ok {
		t.Error("the update.check went once and not again before an answer")
	}
	if err := f.sentinels.Ack(ctx, f.now, current(), []wire.Ack{{ID: id, Outcome: wire.OutcomeDone}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := hasCheck(); ok {
		t.Error("the update.check was sent after its answer")
	}
}

// belfry says when a sentinel goes quiet and when it is back, once each,
// and groups events into episodes.
func TestQuietAndBack(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	b := f.enrol(t, "a-office")

	report := func(at time.Time, items ...wire.Item) {
		t.Helper()
		cur, _ := f.sentinels.Sentinel(ctx, f.access, f.site.ID, b.sentinel.ID)
		for i := range items {
			items[i].Seq = cur.LastSeq + int64(i) + 1
		}
		if _, err := f.sentinels.Ingest(ctx, at, cur, batch(cur, items...)); err != nil {
			t.Fatal(err)
		}
	}
	types := func() []string {
		t.Helper()
		rows, err := f.sentinels.Events(ctx, f.now.Add(time.Hour), f.access, f.site.ID, sentinelbus.History{Since: f.now.Add(-time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range rows.Rows {
			out = append(out, e.Type+"/"+e.Episode)
		}
		slices.Reverse(out)
		return out
	}

	report(f.now, wire.Item{Kind: "event", At: f.now, Iface: "eth0", Target: "192.0.2.53", Type: "probe.failing", Body: jsontext.Value(`{"probe":"dns"}`)})

	for _, step := range []struct {
		after time.Duration
		want  int
	}{{time.Minute, 0}, {3 * time.Minute, 1}, {4 * time.Minute, 0}, {6 * time.Minute, 1}, {10 * time.Minute, 0}} {
		if n, err := f.sentinels.Sweep(ctx, f.now.Add(step.after)); err != nil || n != step.want {
			t.Errorf("sweep %v after = %d, %v; want %d", step.after, n, err, step.want)
		}
	}
	report(f.now.Add(11 * time.Minute))
	if n, _ := f.sentinels.Sweep(ctx, f.now.Add(11*time.Minute)); n != 0 {
		t.Errorf("a sweep after it was back raised %d", n)
	}

	want := []string{"probe.failing/probe:eth0:dns:192.0.2.53", "sentinel.silent/sentinel", "sentinel.offline/sentinel", "sentinel.back/sentinel"}
	if got := types(); !slices.Equal(got, want) {
		t.Errorf("events = %v; want %v", got, want)
	}
}
