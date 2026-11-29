package declareddb_test

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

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
	f := &fixture{t: t, audit: audit, sentinels: sentinels, now: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC),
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
