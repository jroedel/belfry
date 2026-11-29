package declareddb_test

import (
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net/netip"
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
	t        *testing.T
	declared *declaredbus.Business
	audit    *auditbus.Business
	now      time.Time
	owner    userbus.Person
	access   sitebus.Access
	site     sitebus.Site
	sentinel sentinelbus.Sentinel
	approved []string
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
	f := &fixture{t: t, audit: audit, now: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC),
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
