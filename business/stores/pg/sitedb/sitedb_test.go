package sitedb_test

import (
	"errors"
	"log/slog"
	"reflect"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

type fixture struct {
	pool  *pgxpool.Pool
	users *userbus.Business
	sites *sitebus.Business
	audit *auditbus.Business
	now   time.Time
	owner userbus.Person
}

const secret = "the-bootstrap-secret"

// setup makes the first owner the way a fresh belfry does: the bootstrap.
func setup(t *testing.T) fixture {
	t.Helper()
	ctx := t.Context()

	pool := dbtest.Pool(t)
	log := slog.New(slog.DiscardHandler)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), "https://belfry.example.org")

	f := fixture{pool: pool, users: users, sites: sites, audit: audit, now: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}

	req, err := users.BootstrapRequest(ctx, f.now, secret, secret, "owner@example.org", "Owner", "")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _, err := users.SignInWithCode(ctx, f.now, "owner@example.org", req.Code, "")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := users.ClaimBootstrap(ctx, f.now, secret, secret, owner); err != nil || !claimed {
		t.Fatalf("ClaimBootstrap = %v, %v", claimed, err)
	}
	f.owner = owner

	return f
}

func (f fixture) access(t *testing.T, p userbus.Person) sitebus.Access {
	t.Helper()

	a, err := f.sites.Access(t.Context(), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f fixture) site(t *testing.T, name string) sitebus.Site {
	t.Helper()

	s, err := f.sites.CreateSite(t.Context(), f.now, f.owner, f.access(t, f.owner), sitebus.NewSite{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// join invites email to site as role and accepts it, and returns the person.
func (f fixture) join(t *testing.T, site sitebus.Site, email string, role sitebus.Role) userbus.Person {
	t.Helper()
	ctx := t.Context()

	_, token, err := f.sites.Invite(ctx, f.now, f.owner, f.access(t, f.owner), site.ID, email, role)
	if err != nil {
		t.Fatal(err)
	}

	p, err := f.users.EnsurePerson(ctx, f.now, email, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sites.AcceptInvitation(ctx, f.now, p, token); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheBootstrapClaimantIsAnOwner(t *testing.T) {
	f := setup(t)

	if a := f.access(t, f.owner); !a.Owner {
		t.Fatalf("the first owner's access = %+v", a)
	}
}

func TestOnlyAnOwnerCreatesSites(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	s := f.site(t, "Site A")
	if s.TimeZone != "UTC" {
		t.Errorf("time zone = %q; want UTC by default", s.TimeZone)
	}

	if _, err := f.sites.CreateSite(ctx, f.now, f.owner, f.access(t, f.owner), sitebus.NewSite{Name: "site a"}); !errors.Is(err, sitebus.ErrNameTaken) {
		t.Errorf("a second site A = %v; want ErrNameTaken", err)
	}
	if _, err := f.sites.CreateSite(ctx, f.now, f.owner, f.access(t, f.owner), sitebus.NewSite{Name: "Site B", TimeZone: "Mars/Olympus"}); !errors.Is(err, sitebus.ErrInvalid) {
		t.Errorf("a made-up time zone = %v; want ErrInvalid", err)
	}
	if _, err := f.sites.CreateSite(ctx, f.now, f.owner, f.access(t, f.owner), sitebus.NewSite{Name: "  "}); !errors.Is(err, sitebus.ErrInvalid) {
		t.Errorf("a blank name = %v; want ErrInvalid", err)
	}

	admin := f.join(t, s, "admin.a@example.org", sitebus.RoleAdmin)
	if _, err := f.sites.CreateSite(ctx, f.now, admin, f.access(t, admin), sitebus.NewSite{Name: "Site C"}); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a site admin creating a site = %v; want ErrForbidden", err)
	}

	entries, err := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SiteCreate})
	if err != nil || len(entries) != 1 || entries[0].SiteID != s.ID {
		t.Errorf("site.create entries = %+v, %v; want one for site A", entries, err)
	}
}

func TestAnInvitationGrantsItsRoleOnce(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")

	inv, token, err := f.sites.Invite(ctx, f.now, f.owner, f.access(t, f.owner), s.ID, "Viewer.A@example.org", sitebus.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if want := f.now.Add(7 * 24 * time.Hour); !inv.ExpiresAt.Equal(want) {
		t.Errorf("expires %v; want %v", inv.ExpiresAt, want)
	}

	// The invited person exists now, so they can be sent a code.
	req, err := f.users.RequestSignIn(ctx, f.now, "viewer.a@example.org", "")
	if err != nil || !req.Sendable() {
		t.Fatalf("a code for the invited person: %+v, %v", req, err)
	}
	viewer, _, _, err := f.users.SignInWithCode(ctx, f.now, "viewer.a@example.org", req.Code, "")
	if err != nil {
		t.Fatal(err)
	}

	if a := f.access(t, viewer); a.CanView(s.ID) {
		t.Fatal("the invited person sees the site before accepting")
	}

	stranger, _ := f.users.EnsurePerson(ctx, f.now, "other@example.org", "")
	if _, err := f.sites.AcceptInvitation(ctx, f.now, stranger, token); !errors.Is(err, sitebus.ErrWrongPerson) {
		t.Errorf("someone else accepting = %v; want ErrWrongPerson", err)
	}

	if _, err := f.sites.AcceptInvitation(ctx, f.now, viewer, token); err != nil {
		t.Fatal(err)
	}
	a := f.access(t, viewer)
	if !a.CanView(s.ID) || a.CanAdmin(s.ID) {
		t.Errorf("a viewer's access = %+v", a)
	}

	if _, err := f.sites.AcceptInvitation(ctx, f.now, viewer, token); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("accepting twice = %v; want ErrNotFound", err)
	}

	grants, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.MembershipGrant, SiteID: s.ID})
	if len(grants) != 1 || grants[0].ObjectID != viewer.ID.String() {
		t.Errorf("membership.grant entries = %+v", grants)
	}
}

func TestAnInvitationCanBeWithdrawnAndExpires(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	oa := f.access(t, f.owner)

	inv, token, err := f.sites.Invite(ctx, f.now, f.owner, oa, s.ID, "a@example.org", sitebus.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sites.WithdrawInvitation(ctx, f.now, f.owner, oa, s.ID, inv.ID); err != nil {
		t.Fatal(err)
	}
	p, _ := f.users.EnsurePerson(ctx, f.now, "a@example.org", "")
	if _, err := f.sites.AcceptInvitation(ctx, f.now, p, token); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a withdrawn invitation = %v; want ErrNotFound", err)
	}

	_, token, err = f.sites.Invite(ctx, f.now, f.owner, oa, s.ID, "a@example.org", sitebus.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sites.AcceptInvitation(ctx, f.now.Add(7*24*time.Hour), p, token); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a week-old invitation = %v; want ErrNotFound", err)
	}

	if _, err := f.sites.AcceptInvitation(ctx, f.now, p, token+"x"); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a tampered token = %v; want ErrNotFound", err)
	}
}

func TestAViewerChangesNothing(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	viewer := f.join(t, s, "viewer.a@example.org", sitebus.RoleViewer)
	va := f.access(t, viewer)

	if _, _, err := f.sites.Invite(ctx, f.now, viewer, va, s.ID, "x@example.org", sitebus.RoleViewer); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer inviting = %v; want ErrForbidden", err)
	}
	if err := f.sites.Revoke(ctx, f.now, viewer, va, s.ID, viewer.ID); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer revoking = %v; want ErrForbidden", err)
	}

	other := f.site(t, "Site B")
	if _, err := f.sites.Site(ctx, va, other.ID); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("a site the viewer has no role at = %v; want ErrNotFound", err)
	}
	if sites, _ := f.sites.Sites(ctx, va); len(sites) != 1 || sites[0].ID != s.ID {
		t.Errorf("the viewer's sites = %+v; want only site A", sites)
	}
}

// docs/03: a site keeps its last admin unless an owner takes them away.
func TestTheLastAdminStays(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	admin := f.join(t, s, "admin.a@example.org", sitebus.RoleAdmin)
	aa := f.access(t, admin)

	if err := f.sites.ChangeRole(ctx, f.now, admin, aa, s.ID, admin.ID, sitebus.RoleViewer); !errors.Is(err, sitebus.ErrLastAdmin) {
		t.Errorf("the last admin demoting themselves = %v; want ErrLastAdmin", err)
	}
	if err := f.sites.Revoke(ctx, f.now, admin, aa, s.ID, admin.ID); !errors.Is(err, sitebus.ErrLastAdmin) {
		t.Errorf("the last admin leaving = %v; want ErrLastAdmin", err)
	}

	second := f.join(t, s, "admin.b@example.org", sitebus.RoleAdmin)
	if err := f.sites.ChangeRole(ctx, f.now, admin, aa, s.ID, second.ID, sitebus.RoleViewer); err != nil {
		t.Errorf("demoting one of two admins: %v", err)
	}

	if err := f.sites.Revoke(ctx, f.now, f.owner, f.access(t, f.owner), s.ID, admin.ID); err != nil {
		t.Errorf("an owner removing the last admin: %v", err)
	}
	if a := f.access(t, admin); a.CanView(s.ID) {
		t.Error("a removed admin still sees the site")
	}

	for _, v := range []auditbus.Verb{auditbus.MembershipChange, auditbus.MembershipRevoke} {
		if entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: v, SiteID: s.ID}); len(entries) != 1 {
			t.Errorf("%s entries = %d; want 1", v, len(entries))
		}
	}
}

func TestArchivedSitesDropOutOfTheList(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	oa := f.access(t, f.owner)

	if err := f.sites.ArchiveSite(ctx, f.now, f.owner, oa, s.ID); err != nil {
		t.Fatal(err)
	}
	if sites, _ := f.sites.Sites(ctx, oa); len(sites) != 0 {
		t.Errorf("sites after archiving = %+v", sites)
	}

	// The name is free again.
	f.site(t, "Site A")

	if err := f.sites.ArchiveSite(ctx, f.now, f.owner, oa, uuid.NewV7()); err != nil {
		t.Errorf("archiving a site that doesn't exist, as an owner: %v", err)
	}
}

func TestPeopleListsMembersAndOwners(t *testing.T) {
	f := setup(t)
	s := f.site(t, "Site A")
	viewer := f.join(t, s, "viewer.a@example.org", sitebus.RoleViewer)

	people, err := f.sites.People(t.Context(), f.access(t, viewer), s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(people.Members) != 1 || people.Members[0].Person.ID != viewer.ID || people.Members[0].Role != sitebus.RoleViewer {
		t.Errorf("members = %+v", people.Members)
	}
	if len(people.Owners) != 1 || people.Owners[0].Person.ID != f.owner.ID {
		t.Errorf("owners = %+v", people.Owners)
	}
}

// An admin can't step down to viewer by inviting their own address either:
// the last-admin rule holds on every path to a role.
func TestTheLastAdminCantInviteThemselvesDown(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	admin := f.join(t, s, "admin.a@example.org", sitebus.RoleAdmin)
	aa := f.access(t, admin)

	_, token, err := f.sites.Invite(ctx, f.now, admin, aa, s.ID, "admin.a@example.org", sitebus.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.sites.AcceptInvitation(ctx, f.now, admin, token); !errors.Is(err, sitebus.ErrLastAdmin) {
		t.Errorf("the last admin accepting a viewer invitation = %v; want ErrLastAdmin", err)
	}
	if a := f.access(t, admin); !a.CanAdmin(s.ID) {
		t.Error("the site lost its last admin")
	}

	// With a second admin, the same step is allowed.
	f.join(t, s, "admin.b@example.org", sitebus.RoleAdmin)
	if _, err := f.sites.AcceptInvitation(ctx, f.now, admin, token); err != nil {
		t.Errorf("stepping down with another admin there: %v", err)
	}
}

func TestProbeTargetsStartAsTheDefaultsAndCanBeTheSitesOwn(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	owner := f.access(t, f.owner)

	var woken []uuid.UUID
	f.sites.OnProbesChanged(func(id uuid.UUID) { woken = append(woken, id) })

	got, err := f.sites.Probes(ctx, owner, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Default || got.Probes.DNSName != "belfry.example.org" || got.Probes.HTTP[0] != "https://belfry.example.org/v1/204" {
		t.Errorf("a new site's probe targets = %+v, want belfry's defaults, belfry first", got)
	}

	own := wire.Probes{
		DNSName: " example.org. ",
		DNS:     []string{"192.0.2.53", "", "192.0.2.53", "[2001:db8::53]:5353"},
		DoT:     []string{"dns.example.org"},
		HTTP:    []string{"http://example.org/204"},
		NTP:     []string{"192.0.2.123", "time.example.org:1123"},
	}
	if err := f.sites.SetProbes(ctx, f.now, f.owner, owner, s.ID, &own); err != nil {
		t.Fatal(err)
	}

	got, _ = f.sites.Probes(ctx, owner, s.ID)
	want := wire.Probes{
		DNSName: "example.org",
		DNS:     []string{"192.0.2.53", "[2001:db8::53]:5353"},
		DoT:     []string{"dns.example.org"},
		HTTP:    []string{"http://example.org/204"},
		NTP:     []string{"192.0.2.123", "time.example.org:1123"},
	}
	if got.Default || !reflect.DeepEqual(got.Probes, want) {
		t.Errorf("after saving, the targets = %+v, want %+v", got, want)
	}
	if sp, _ := f.sites.SiteProbes(ctx, s.ID); !reflect.DeepEqual(sp, want) {
		t.Errorf("SiteProbes = %+v, want the site's own", sp)
	}

	if err := f.sites.SetProbes(ctx, f.now, f.owner, owner, s.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.sites.Probes(ctx, owner, s.ID); !got.Default {
		t.Error("resetting left the site's own targets in place")
	}

	if entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.SiteUpdate, SiteID: s.ID}); len(entries) != 2 {
		t.Errorf("%d site.update entries, want one for each change", len(entries))
	}
	if len(woken) != 2 || woken[0] != s.ID {
		t.Errorf("OnProbesChanged ran for %v, want the site twice", woken)
	}
}

func TestOnlyAdminsChangeProbeTargets(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	s := f.site(t, "Site A")
	viewer := f.join(t, s, "viewer@example.org", sitebus.RoleViewer)

	p := sitebus.DefaultProbes("")
	if err := f.sites.SetProbes(ctx, f.now, viewer, f.access(t, viewer), s.ID, &p); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer changing probe targets = %v, want ErrForbidden", err)
	}
	if _, err := f.sites.Probes(ctx, f.access(t, viewer), s.ID); err != nil {
		t.Errorf("a viewer reading probe targets = %v", err)
	}

	bad := p
	bad.HTTP = []string{"ftp://example.org/"}
	if err := f.sites.SetProbes(ctx, f.now, f.owner, f.access(t, f.owner), s.ID, &bad); !errors.Is(err, sitebus.ErrInvalid) {
		t.Errorf("an ftp address = %v, want ErrInvalid", err)
	}
}
