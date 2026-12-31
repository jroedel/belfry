package declareddb_test

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/declareddb"
	"github.com/jroedel/belfry/business/stores/pg/sentineldb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

type fixture struct {
	t         *testing.T
	pool      *pgxpool.Pool
	sentinels *sentinelbus.Business
	declared  *declaredbus.Business
	audit     *auditbus.Business
	now       time.Time
	owner     userbus.Person
	access    sitebus.Access
	site      sitebus.Site
	sentinel  sentinelbus.Sentinel
	approved  []string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := t.Context()

	pool := dbtest.Pool(t)
	log := slog.New(slog.DiscardHandler)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), "https://belfry.example.org")
	sentinels := sentinelbus.New(log, sentineldb.New(pool), audit, pgdb.Transactor(pool), sites.SiteProbes)
	f := &fixture{t: t, pool: pool, audit: audit, sentinels: sentinels, now: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC),
		declared: declaredbus.New(log, declareddb.New(pool), audit, pgdb.Transactor(pool))}
	f.declared.OnApproved(func(uuid.UUID) { f.approved = append(f.approved, "approved") })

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

	code, _, err := sentinels.NewEnrolmentCode(ctx, f.now, f.owner, f.access, f.site.ID, "a-hall", sentinelbus.ProfilePi5)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	if f.sentinel, _, err = sentinels.Enrol(ctx, f.now, wire.EnrolRequest{
		Code: code, SignKey: pub, SealKey: make([]byte, 32), Version: "v0.1.0", OS: "linux", Arch: "arm64",
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) doc(vlan int) declaredbus.Doc {
	return declaredbus.Doc{
		Sentinels: []declaredbus.Placement{{Sentinel: f.sentinel.ID, Place: "upstairs hall"}},
		Links: []declaredbus.Link{{Sentinel: f.sentinel.ID, Iface: "eth0", VLAN: vlan,
			Subnet: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("192.0.2.1"), SpeedMbps: 1000, Duplex: "full"}},
		Networks:   []declaredbus.Network{{SSID: "a-hall", Security: "wpa3-transition", PMF: "capable", Bands: []string{"5"}}},
		Neighbours: []string{"next-door"},
	}
}

func TestADraftIsApprovedAsVersions(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	cur, err := f.declared.Current(ctx, f.access, f.site.ID)
	if err != nil || cur.Number != 0 {
		t.Fatalf("a new site's declared state = %+v, %v; want no version", cur, err)
	}
	if _, err := f.declared.Approve(ctx, f.now, f.owner, f.access, f.site.ID, "", true); !errors.Is(err, declaredbus.ErrNoDraft) {
		t.Errorf("approving with no draft = %v; want ErrNoDraft", err)
	}

	if err := f.declared.SaveDraft(ctx, f.now, f.owner, f.access, f.site.ID, 0, f.doc(10)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.declared.Approve(ctx, f.now, f.owner, f.access, f.site.ID, "first", false); !errors.Is(err, declaredbus.ErrInvalid) {
		t.Errorf("approving without saying the admins are authorised = %v; want ErrInvalid", err)
	}
	v1, err := f.declared.Approve(ctx, f.now, f.owner, f.access, f.site.ID, "adopted after a week", true)
	if err != nil || v1.Number != 1 {
		t.Fatalf("the first approval = %+v, %v; want version 1", v1, err)
	}
	if _, ok, _ := f.declared.Draft(ctx, f.access, f.site.ID); ok {
		t.Error("the draft is still there after it was approved")
	}

	// A second draft, then someone approves a third in the meantime: the
	// second can't be approved over it.
	if err := f.declared.SaveDraft(ctx, f.now, f.owner, f.access, f.site.ID, 1, f.doc(20)); err != nil {
		t.Fatal(err)
	}
	v2, err := f.declared.Approve(ctx, f.now.Add(time.Hour), f.owner, f.access, f.site.ID, "", true)
	if err != nil || v2.Number != 2 {
		t.Fatalf("the second approval = %+v, %v", v2, err)
	}
	if err := f.declared.SaveDraft(ctx, f.now, f.owner, f.access, f.site.ID, 1, f.doc(30)); !errors.Is(err, declaredbus.ErrStale) {
		t.Errorf("a draft from version 1 after version 2 = %v; want ErrStale", err)
	}

	cur, err = f.declared.Current(ctx, f.access, f.site.ID)
	if err != nil || cur.Number != 2 || cur.Doc.Links[0].VLAN != 20 || cur.ApprovedByLabel == "" {
		t.Errorf("current = %+v, %v; want version 2 with VLAN 20 and who approved it", cur, err)
	}
	old, err := f.declared.Version(ctx, f.access, f.site.ID, 1)
	if err != nil || old.Note != "adopted after a week" {
		t.Errorf("version 1 = %+v, %v", old, err)
	}
	changes := declaredbus.Diff(old.Doc, cur.Doc)
	if len(changes) != 1 || changes[0].Field != "vlan" || changes[0].From != "10" || changes[0].To != "20" {
		t.Errorf("diff 1→2 = %+v; want the VLAN", changes)
	}
	vs, err := f.declared.Versions(ctx, f.access, f.site.ID)
	if err != nil || len(vs) != 2 || vs[0].Number != 2 {
		t.Errorf("versions = %+v, %v; want 2 then 1", vs, err)
	}

	entries, err := f.audit.List(ctx, auditbus.Filter{SiteID: f.site.ID, Verb: auditbus.DeclaredApprove})
	if err != nil || len(entries) != 2 || entries[1].Reason != "adopted after a week" || entries[0].Before == nil {
		t.Errorf("audit = %+v, %v; want two approvals, the first with its note, the second with what it replaced", entries, err)
	}
	if len(f.approved) != 2 {
		t.Errorf("OnApproved ran %d times; want 2", len(f.approved))
	}
}

func TestOnlyAdminsChangeTheDeclaredState(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	nobody := sitebus.Access{}

	if err := f.declared.SaveDraft(ctx, f.now, f.owner, nobody, f.site.ID, 0, f.doc(10)); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a stranger saving a draft = %v; want ErrNotFound", err)
	}
	if _, err := f.declared.Current(ctx, nobody, f.site.ID); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a stranger reading = %v; want ErrNotFound", err)
	}
	if err := f.declared.Discard(ctx, f.access, f.site.ID); !errors.Is(err, declaredbus.ErrNoDraft) {
		t.Errorf("discarding nothing = %v; want ErrNoDraft", err)
	}
	bad := f.doc(10)
	bad.Networks[0].Security = "wep"
	if err := f.declared.SaveDraft(ctx, f.now, f.owner, f.access, f.site.ID, 0, bad); !errors.Is(err, declaredbus.ErrInvalid) {
		t.Errorf("saving an unknown security = %v; want ErrInvalid", err)
	}
}

// send has the fixture's sentinel report items, as of at.
func (f *fixture) send(at time.Time, items ...wire.Item) {
	f.t.Helper()
	cur, err := f.sentinels.Sentinel(f.t.Context(), f.access, f.site.ID, f.sentinel.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	for i := range items {
		items[i].Seq = cur.LastSeq + int64(i) + 1
		if items[i].At.IsZero() {
			items[i].At = at
		}
	}
	b := wire.Batch{Protocol: wire.Protocol, Sentinel: cur.ID.String(), Version: "v0.1.1", Items: items}
	if res, err := f.sentinels.Ingest(f.t.Context(), at, cur, b); err != nil || res.Dropped != 0 {
		f.t.Fatalf("a batch = %+v, %v", res, err)
	}
}

func ap(ssid, bssid string, signal int, security, pmf string) string {
	return fmt.Sprintf(`{"ssid":%q,"bssid":%q,"band":"5","channel":36,"freq_mhz":5180,"signal_dbm":%d,"security":%q,"pmf":%q,"age_s":3}`, ssid, bssid, signal, security, pmf)
}

// twoDays sends two days of an invented site: a wired and a Wi-Fi link,
// and a scan an hour hearing the site's networks, a hidden one, a guest
// network that two access points secure differently, a neighbour heard
// now and then, and a café heard twice.
func (f *fixture) twoDays() {
	start := f.now.Add(-48 * time.Hour)
	f.send(start,
		wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(`{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":1000,"duplex":"full"}`)},
		wire.Item{Kind: "link", Iface: "wlan0", State: jsontext.Value(`{"up":true,"carrier":true,"addresses":["198.51.100.20/24"],"gateway":"198.51.100.1","wireless":true,"ssid":"a-hall","band":"5","channel":36}`)},
	)
	// Two hours at 10 Mbit/s: a blip, not what the link is.
	f.send(f.now.Add(-3*time.Hour), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(`{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":10,"duplex":"full"}`)})
	f.send(f.now.Add(-time.Hour), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(`{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":1000,"duplex":"full"}`)})

	for h := range 48 {
		aps := []string{
			ap("a-hall", "00:00:5e:00:53:01", -50, "wpa3-sae", "required"),
			ap("", "00:00:5e:00:53:02", -60, "wpa2-psk", "capable"),
			ap("a-guest", "00:00:5e:00:53:03", -55, "open", "off"),
			ap("a-guest", "00:00:5e:00:53:04", -58, "owe", "required"),
		}
		if h%5 < 2 {
			aps = append(aps, ap("next-door", "00:00:5e:00:53:10", -80, "wpa2-psk", "capable"))
		}
		if h < 2 {
			aps = append(aps, ap("cafe-guest", "00:00:5e:00:53:20", -85, "open", "off"))
		}
		f.send(start.Add(time.Duration(h)*time.Hour+time.Minute), wire.Item{Kind: "scan", Iface: "wlan0", APs: jsontext.Value("[" + strings.Join(aps, ",") + "]")})
	}
}

func TestAdoptionDraftsFromAWeekOfReports(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	if r, err := f.declared.Ready(ctx, f.now, f.access, f.site.ID); err != nil || r.Ready || !r.Since.IsZero() {
		t.Errorf("readiness with no reports = %+v, %v", r, err)
	}
	if _, err := f.declared.Adopt(ctx, f.now, f.owner, f.access, f.site.ID, true); !errors.Is(err, declaredbus.ErrInvalid) {
		t.Errorf("adopting with no reports = %v; want ErrInvalid", err)
	}

	f.twoDays()
	if r, err := f.declared.Ready(ctx, f.now, f.access, f.site.ID); err != nil || !r.Ready {
		t.Errorf("readiness after two days = %+v, %v; want ready", r, err)
	}

	d, err := f.declared.Adopt(ctx, f.now, f.owner, f.access, f.site.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Doc.Links) != 2 {
		t.Fatalf("links = %+v; want eth0 and wlan0", d.Doc.Links)
	}
	eth, wlan := d.Doc.Links[0], d.Doc.Links[1]
	if eth.Iface != "eth0" || eth.SpeedMbps != 1000 || eth.Duplex != "full" || eth.Subnet.String() != "192.0.2.0/24" || eth.Gateway.String() != "192.0.2.1" {
		t.Errorf("eth0 = %+v; want 1000 Mbit/s full duplex on 192.0.2.0/24 via 192.0.2.1", eth)
	}
	if wlan.SSID != "a-hall" || len(wlan.Bands) != 1 || wlan.Bands[0] != "5" || wlan.SpeedMbps != 0 {
		t.Errorf("wlan0 = %+v; want a-hall on 5 GHz", wlan)
	}

	var names []string
	for _, n := range d.Doc.Networks {
		names = append(names, n.SSID)
	}
	if strings.Join(names, ",") != ",a-guest,a-hall" || d.Doc.Networks[2].Security != "wpa3-sae" || d.Doc.Networks[2].PMF != "required" {
		t.Errorf("networks = %+v; want the hidden one, a-guest and a-hall as heard", d.Doc.Networks)
	}
	for _, n := range d.Doc.Networks {
		if !slices.Equal(n.HeardBy, []uuid.UUID{f.sentinel.ID}) {
			t.Errorf("%q is heard by %v; want the sentinel that heard it", n.SSID, n.HeardBy)
		}
	}
	if strings.Join(d.Doc.Neighbours, ",") != "next-door" {
		t.Errorf("neighbours = %q; want next-door, and not the café heard twice", d.Doc.Neighbours)
	}

	var findings, seen []string
	for _, n := range d.Findings {
		if n.Seen {
			seen = append(seen, n.Item+": "+n.Says)
		} else {
			findings = append(findings, n.Item+": "+n.Says)
		}
	}
	if len(findings) != 2 || !strings.Contains(strings.Join(findings, "\n"), "a-guest: heard with more than one security: open, owe") {
		t.Errorf("findings = %q; want a-guest's two securities and its PMF", findings)
	}
	if !strings.Contains(strings.Join(seen, "\n"), "cafe-guest: heard in 4% of scans, at best -85 dBm; left out") {
		t.Errorf("seen = %q", seen)
	}

	if _, err := f.declared.Adopt(ctx, f.now, f.owner, f.access, f.site.ID, false); !errors.Is(err, declaredbus.ErrInvalid) {
		t.Errorf("adopting over a waiting draft = %v; want ErrInvalid", err)
	}

	// Approved, then adopted again after a second wired interface comes
	// up: the draft is version 1 plus that link, and nothing else.
	if _, err := f.declared.Approve(ctx, f.now, f.owner, f.access, f.site.ID, "", true); err != nil {
		t.Fatal(err)
	}
	f.send(f.now.Add(time.Minute), wire.Item{Kind: "link", Iface: "eth1", State: jsontext.Value(`{"up":true,"carrier":true,"speed_mbps":100,"duplex":"full"}`)})
	cur, _ := f.declared.Current(ctx, f.access, f.site.ID)
	again, err := f.declared.Adopt(ctx, f.now.Add(10*time.Minute), f.owner, f.access, f.site.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	changes := declaredbus.Diff(cur.Doc, again.Doc)
	if again.Base != 1 || len(changes) != 1 || changes[0].Item != "eth1" || changes[0].Field != "" {
		t.Errorf("adopting again = base %d, changes %+v; want version 1 with eth1 added", again.Base, changes)
	}
}

func TestAdoptionWaitsForADay(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.send(f.now.Add(-3*time.Hour), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(`{"up":true,"speed_mbps":1000,"duplex":"full"}`)})

	if r, _ := f.declared.Ready(ctx, f.now, f.access, f.site.ID); r.Ready || r.Since.IsZero() {
		t.Errorf("readiness after three hours = %+v; want not yet", r)
	}
	if _, err := f.declared.Adopt(ctx, f.now, f.owner, f.access, f.site.ID, false); !errors.Is(err, declaredbus.ErrInvalid) || !strings.Contains(err.Error(), "3 hours") {
		t.Errorf("adopting after three hours = %v; want ErrInvalid saying how long", err)
	}
	if d, err := f.declared.Adopt(ctx, f.now, f.owner, f.access, f.site.ID, true); err != nil || len(d.Doc.Links) != 1 {
		t.Errorf("adopting anyway = %+v, %v; want eth0", d.Doc.Links, err)
	}
}

// drifts is the site's drift as "field: declared → observed (state)".
func (f *fixture) drifts(at time.Time) []string {
	f.t.Helper()
	list, err := f.declared.Drifts(f.t.Context(), at, f.access, f.site.ID, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, d := range list {
		state := "open"
		if !d.ClearedAt.IsZero() {
			state = d.ClearReason
		}
		out = append(out, d.Part.String()+" "+d.Item+" "+d.Field+": "+d.Declared+" → "+d.Observed+" ("+state+")")
	}
	slices.Sort(out)
	return out
}

func (f *fixture) check(at time.Time, opened, cleared int) {
	f.t.Helper()
	o, c, err := f.declared.Check(f.t.Context(), at)
	if err != nil || o != opened || c != cleared {
		f.t.Errorf("at %s: opened %d, cleared %d, %v; want %d and %d", at.Format("15:04"), o, c, err, opened, cleared)
	}
}

func scanOf(aps ...string) wire.Item {
	return wire.Item{Kind: "scan", Iface: "wlan0", APs: jsontext.Value("[" + strings.Join(aps, ",") + "]")}
}

func TestDriftOpensAndClears(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	t0 := f.now

	doc := declaredbus.Doc{
		Links: []declaredbus.Link{{Sentinel: f.sentinel.ID, Iface: "eth0",
			Subnet: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("192.0.2.1"), SpeedMbps: 1000, Duplex: "full"}},
		Networks:   []declaredbus.Network{{SSID: "a-hall", Security: "wpa3-sae", PMF: "required", Bands: []string{"5"}}},
		Neighbours: []string{"next-door"},
		Thresholds: declaredbus.Thresholds{DNSMS: 100},
	}
	if err := f.declared.SaveDraft(ctx, t0, f.owner, f.access, f.site.ID, 0, doc); err != nil {
		t.Fatal(err)
	}
	if _, err := f.declared.Approve(ctx, t0, f.owner, f.access, f.site.ID, "", true); err != nil {
		t.Fatal(err)
	}

	good := `{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":1000,"duplex":"full"}`
	f.send(t0.Add(-time.Hour), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(good)})
	hall := ap("a-hall", "00:00:5e:00:53:01", -50, "wpa3-sae", "required")
	f.send(t0.Add(-5*time.Minute), scanOf(hall, ap("next-door", "00:00:5e:00:53:10", -60, "wpa2-psk", "capable"), ap("a-stranger", "00:00:5e:00:53:66", -55, "open", "off")))

	// All as declared: no drift, and the strong stranger is news, once.
	f.check(t0, 0, 0)
	f.check(t0.Add(time.Minute), 0, 0)
	var news int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM event WHERE type = 'scan.new_network' AND body->>'ssid' = 'a-stranger'").Scan(&news); err != nil || news != 1 {
		t.Errorf("scan.new_network for a-stranger = %d, %v; want one, and none for the neighbour", news, err)
	}

	// The link moves to VLAN 20 at 100 Mbit/s, and DNS is slow for five
	// minutes: three drifts.
	f.send(t0.Add(2*time.Minute), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(
		`{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":100,"duplex":"full","vlan":20}`)})
	for m := range 5 {
		f.send(t0.Add(time.Duration(3+m)*time.Minute), wire.Item{Kind: "observation", Iface: "eth0", Metric: "probe.dns.ms", Target: "192.0.2.53",
			Stance: "passive", N: 6, Min: 200, Max: 300, Mean: 250, Last: 250})
	}
	t1 := t0.Add(8 * time.Minute)
	f.check(t1, 3, 0)
	want := []string{
		"links eth0 speed: 1000 Mbit/s → 100 Mbit/s (open)",
		"links eth0 vlan: untagged → 20 (open)",
		"thresholds dns 192.0.2.53 slow: at most 100 ms → over it for 5 minutes, at least 250 ms (open)",
	}
	if got := f.drifts(t1); !slices.Equal(got, want) {
		t.Errorf("drift =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	f.check(t1.Add(time.Minute), 0, 0)

	// DNS has nothing new in five minutes but was reported in the last half
	// hour: no evidence either way, so it stays.
	t2 := t0.Add(30 * time.Minute)
	f.check(t2, 0, 0)

	// Version 2 declares what the link now is: its two drifts clear as the
	// declared state changing to match.
	doc.Links[0].VLAN, doc.Links[0].SpeedMbps = 20, 100
	if err := f.declared.SaveDraft(ctx, t2, f.owner, f.access, f.site.ID, 1, doc); err != nil {
		t.Fatal(err)
	}
	if _, err := f.declared.Approve(ctx, t2, f.owner, f.access, f.site.ID, "", true); err != nil {
		t.Fatal(err)
	}
	if _, c, err := f.declared.CheckSite(ctx, t2.Add(time.Second), f.site.ID); err != nil || c != 2 {
		t.Errorf("checking after version 2 cleared %d, %v; want the link's two", c, err)
	}
	got := strings.Join(f.drifts(t2.Add(time.Minute)), "\n")
	if !strings.Contains(got, "links eth0 vlan: untagged → 20 (the declared state changed to match (version 2))") {
		t.Errorf("drift after version 2 =\n%s", got)
	}

	counts, err := f.declared.OpenDriftCounts(ctx, f.access)
	if err != nil || counts[f.site.ID] != 1 {
		t.Errorf("open drift counts = %v, %v; want DNS's", counts, err)
	}

	// Half an hour after DNS was last reported, its drift clears as no
	// longer reported.
	f.check(t0.Add(40*time.Minute), 0, 1)
	got = strings.Join(f.drifts(t0.Add(41*time.Minute)), "\n")
	if !strings.Contains(got, "(the probe is no longer reported)") {
		t.Errorf("drift at 09:40 =\n%s", got)
	}

	var events int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM event WHERE type LIKE 'drift.%' AND episode LIKE 'drift:%'").Scan(&events); err != nil || events != 6 {
		t.Errorf("drift events = %d, %v; want three opened and three cleared", events, err)
	}
}

// A scan that lacks the network its own radio is associated with didn't
// listen, as brcmfmac's didn't on sentinels up to v0.2.0: it can't say a
// declared network wasn't heard (#75). A scan that hears its own network
// can.
func TestAScanWithoutItsOwnNetworkProvesNothing(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	t0 := f.now

	doc := declaredbus.Doc{Networks: []declaredbus.Network{
		{SSID: "a-hall", Security: "wpa3-sae", PMF: "required", HeardBy: []uuid.UUID{f.sentinel.ID}},
		{SSID: "next-door", Security: "wpa2-psk", PMF: "capable"},
	}}
	if err := f.declared.SaveDraft(ctx, t0, f.owner, f.access, f.site.ID, 0, doc); err != nil {
		t.Fatal(err)
	}
	if _, err := f.declared.Approve(ctx, t0, f.owner, f.access, f.site.ID, "", true); err != nil {
		t.Fatal(err)
	}

	f.send(t0.Add(-time.Hour), wire.Item{Kind: "link", Iface: "wlan0", State: jsontext.Value(
		`{"up":true,"wireless":true,"ssid":"a-hall","bssid":"00:00:5e:00:53:01"}`)})
	for m := range 3 {
		f.send(t0.Add(time.Duration(5*m-20)*time.Minute), scanOf())
	}
	f.send(t0.Add(-time.Minute), scanOf(ap("next-door", "00:00:5e:00:53:10", -60, "wpa2-psk", "capable")))
	f.check(t0, 0, 0)
	if got := f.drifts(t0); len(got) != 0 {
		t.Errorf("drift from scans that missed their own network =\n%s", strings.Join(got, "\n"))
	}

	// Associated with next-door now, a scan that hears it is complete, and
	// a-hall's absence from it counts.
	f.send(t0.Add(time.Minute), wire.Item{Kind: "link", Iface: "wlan0", State: jsontext.Value(
		`{"up":true,"wireless":true,"ssid":"next-door","bssid":"00:00:5E:00:53:10"}`)})
	t1 := t0.Add(10 * time.Minute)
	for _, at := range []time.Time{t0.Add(4 * time.Minute), t0.Add(9 * time.Minute)} {
		f.send(at, scanOf(ap("next-door", "00:00:5e:00:53:10", -60, "wpa2-psk", "capable")))
	}
	f.check(t1, 1, 0)
	if got := f.drifts(t1); !slices.Contains(got, `networks "a-hall" heard: heard → not heard in an hour (open)`) {
		t.Errorf("drift after three complete scans =\n%s", strings.Join(got, "\n"))
	}
}

// A network at the edge of a sentinel's range is one drift, not one for
// each scan that catches it (#96); and it ends once no sentinel is
// expected to hear the network, which stays declared.
func TestAStrayScanDoesntClearANetworkNotHeard(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	t0 := f.now

	approve := func(at time.Time, base int, heardBy ...uuid.UUID) {
		t.Helper()
		doc := declaredbus.Doc{Networks: []declaredbus.Network{{SSID: "a-hall", Security: "wpa3-sae", PMF: "required", HeardBy: heardBy}},
			Neighbours: []string{"next-door"}}
		if err := f.declared.SaveDraft(ctx, at, f.owner, f.access, f.site.ID, base, doc); err != nil {
			t.Fatal(err)
		}
		if _, err := f.declared.Approve(ctx, at, f.owner, f.access, f.site.ID, "", true); err != nil {
			t.Fatal(err)
		}
	}
	at := t0
	round := func(hears bool, opened, cleared int) {
		t.Helper()
		at = at.Add(5 * time.Minute)
		aps := []string{ap("next-door", "00:00:5e:00:53:10", -60, "wpa2-psk", "capable")}
		if hears {
			aps = append(aps, ap("a-hall", "00:00:5e:00:53:01", -88, "wpa3-sae", "required"))
		}
		f.send(at, scanOf(aps...))
		f.check(at, opened, cleared)
	}

	approve(t0, 0, f.sentinel.ID)
	round(false, 0, 0)
	round(false, 0, 0)
	round(false, 1, 0)
	round(true, 0, 0)
	for range 13 {
		round(false, 0, 0)
	}

	// Heard three rounds running, it is back.
	round(true, 0, 0)
	round(true, 0, 0)
	round(true, 0, 1)

	// Gone for an hour, it is drift again.
	for range 12 {
		round(false, 0, 0)
	}
	round(false, 1, 0)

	approve(at, 1)
	f.check(at.Add(time.Second), 0, 1)
	if got := strings.Join(f.drifts(at.Add(time.Minute)), "\n"); !strings.Contains(got, "(the declared state doesn't expect this sentinel to hear it)") {
		t.Errorf("drift after version 2 =\n%s", got)
	}
	round(false, 0, 0)
}

// What a sentinel reports while carried about on a walkabout describes the
// rooms it passed through, not its place: no drift opens from it, and no
// network it heard on the way is news.
func TestAWalkaboutIsNotDrift(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	t0 := f.now

	if err := f.declared.SaveDraft(ctx, t0, f.owner, f.access, f.site.ID, 0, f.doc(0)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.declared.Approve(ctx, t0, f.owner, f.access, f.site.ID, "", true); err != nil {
		t.Fatal(err)
	}
	good := `{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":1000,"duplex":"full"}`
	f.send(t0.Add(-time.Hour), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(good)})
	f.send(t0.Add(-time.Minute), scanOf(ap("a-hall", "00:00:5e:00:53:01", -50, "wpa3-transition", "capable"), ap("next-door", "00:00:5e:00:53:10", -60, "wpa2-psk", "capable")))
	f.check(t0, 0, 0)

	if _, _, err := f.sentinels.StartWalkabout(ctx, t0, f.owner.Actor(), f.access, f.site.ID, f.sentinel.ID, sentinelbus.WalkaboutRequest{}); err != nil {
		t.Fatal(err)
	}
	f.send(t0.Add(2*time.Minute), wire.Item{Kind: "link", Iface: "eth0", State: jsontext.Value(
		`{"up":true,"carrier":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":100,"duplex":"full","vlan":20}`)})
	f.send(t0.Add(3*time.Minute), scanOf(ap("a-hall", "00:00:5e:00:53:01", -50, "wpa3-transition", "capable"), ap("a-stranger", "00:00:5e:00:53:66", -40, "open", "off")))
	f.check(t0.Add(5*time.Minute), 0, 0)

	var news int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM event WHERE type = 'scan.new_network'").Scan(&news); err != nil || news != 0 {
		t.Errorf("scan.new_network = %d, %v; want none from the walk", news, err)
	}
	if got := f.drifts(t0.Add(6 * time.Minute)); len(got) != 0 {
		t.Errorf("drift = %q", got)
	}
}
