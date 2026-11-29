// Package sitebus is sites, who may do what at them, and invitations
// (docs/03, "Roles").
//
// Every rule about access lives here. A handler asks Access what a person
// may see and hands every change to the bus with the person making it; the
// bus checks the role itself and refuses with ErrForbidden, so a handler
// that forgets a check still can't make a change it shouldn't.
//
// Each change writes its audit entry in the change's own transaction.
package sitebus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"uuid"

	// Time zones are checked against the IANA database, and the host's copy
	// can't be relied on: belfry runs as one static binary on shared
	// hosting.
	_ "time/tzdata"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/credential"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/seal"
)

// invitationLife is how long an invitation's link works (docs/03).
const invitationLife = 7 * 24 * time.Hour

// maxNameLen is the longest a site's name may be, in characters.
const maxNameLen = 80

// Errors a caller can tell apart.
var (
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("you don't have access to do that")
	ErrInvalid   = errors.New("invalid")
	ErrNameTaken = errors.New("a site already has that name")
	// ErrLastAdmin refuses taking a site's last admin away, unless an owner
	// does it (docs/03).
	ErrLastAdmin = errors.New("a site keeps at least one admin unless an owner removes them")
	// ErrWrongPerson means the signed-in person is not the one an
	// invitation was sent to.
	ErrWrongPerson = errors.New("this invitation is for someone else")
)

// Site is one network belfry watches.
type Site struct {
	ID         uuid.UUID
	Name       string
	TimeZone   string
	CreatedAt  time.Time
	ArchivedAt time.Time // zero while the site is in use
}

// Membership is one role one person holds. SiteID is the zero UUID for an
// owner, whose role covers every site.
type Membership struct {
	PersonID  uuid.UUID
	SiteID    uuid.UUID
	Role      Role
	GrantedBy uuid.UUID // zero for the first owner
	GrantedAt time.Time
}

// Member is a person and the role they hold at a site.
type Member struct {
	Person    userbus.Person
	Role      Role
	GrantedAt time.Time
}

// Invitation is an offer of a role at a site, sent to an address. Its token
// is not in it, only the token's hash.
type Invitation struct {
	ID          uuid.UUID
	SiteID      uuid.UUID
	Email       string
	Role        Role
	Hash        []byte
	CreatedBy   uuid.UUID
	CreatedAt   time.Time
	ExpiresAt   time.Time
	UsedAt      time.Time // zero until accepted
	WithdrawnAt time.Time // zero unless withdrawn
}

// Open reports whether the invitation can still be accepted at now.
func (i Invitation) Open(now time.Time) bool {
	return i.UsedAt.IsZero() && i.WithdrawnAt.IsZero() && now.Before(i.ExpiresAt)
}

// Access is everything one person may do.
type Access struct {
	Owner bool
	Roles map[uuid.UUID]Role
}

// CanView reports whether the person may read site.
func (a Access) CanView(site uuid.UUID) bool {
	_, ok := a.Roles[site]
	return a.Owner || ok
}

// CanAdmin reports whether the person may change things at site.
func (a Access) CanAdmin(site uuid.UUID) bool {
	return a.Owner || a.Roles[site] == RoleAdmin
}

// Sites is the sites the person holds a role at, or nil for an owner, who
// may see every site. It has the shape auditbus.Filter.Sites wants.
func (a Access) Sites() []uuid.UUID {
	if a.Owner {
		return nil
	}

	ids := make([]uuid.UUID, 0, len(a.Roles))
	for id := range a.Roles {
		ids = append(ids, id)
	}
	return ids
}

// Storer is where sites, memberships and invitations are kept. sitedb is
// the Postgres one.
type Storer interface {
	WithTx(tx pgdb.DB) Storer

	// InsertSite returns ErrNameTaken when a site in use has the name.
	InsertSite(ctx context.Context, s Site) error
	SiteByID(ctx context.Context, id uuid.UUID) (Site, error)
	// Sites lists the sites in use, by name. ids nil means all of them.
	Sites(ctx context.Context, ids []uuid.UUID) ([]Site, error)
	// ArchiveSite reports false when the site was already archived.
	ArchiveSite(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	// Probes is nil while the site uses belfry's defaults.
	Probes(ctx context.Context, siteID uuid.UUID) (*wire.Probes, error)
	// SetProbes keeps p; nil returns the site to the defaults.
	SetProbes(ctx context.Context, siteID uuid.UUID, p *wire.Probes) error

	// UpdateHold is "" while the site's sentinels may install any release.
	UpdateHold(ctx context.Context, siteID uuid.UUID) (string, error)
	SetUpdateHold(ctx context.Context, siteID uuid.UUID, version string) error

	// ClaudeMaySwitch is whether Claude may act directly at the site
	// (claude.go).
	ClaudeMaySwitch(ctx context.Context, siteID uuid.UUID) (bool, error)
	SetClaudeMaySwitch(ctx context.Context, siteID uuid.UUID, on bool) error

	// Places is the site's places, in order (places.go).
	Places(ctx context.Context, siteID uuid.UUID) ([]string, error)
	SetPlaces(ctx context.Context, siteID uuid.UUID, places []string) error

	// A site's saved Wi-Fi passwords (wifi.go). SetWiFiPassword reports
	// whether it replaced one; WiFiPassword is ErrNotFound when none is
	// saved for the name.
	WiFiPasswords(ctx context.Context, siteID uuid.UUID) ([]SavedPassword, error)
	WiFiPassword(ctx context.Context, siteID uuid.UUID, ssid string) (StoredPassword, error)
	SetWiFiPassword(ctx context.Context, p StoredPassword) (bool, error)
	DeleteWiFiPassword(ctx context.Context, siteID uuid.UUID, ssid string) (bool, error)

	MembershipsOf(ctx context.Context, personID uuid.UUID) ([]Membership, error)
	Members(ctx context.Context, siteID uuid.UUID) ([]Member, error)
	Owners(ctx context.Context) ([]Member, error)
	// Membership returns ErrNotFound when the person holds no role at site.
	Membership(ctx context.Context, personID, siteID uuid.UUID) (Membership, error)
	// PutMembership inserts the membership, or changes the role of the one
	// the person already holds at its site.
	PutMembership(ctx context.Context, m Membership) error
	DeleteMembership(ctx context.Context, personID, siteID uuid.UUID) error
	// LockAdmins returns the site's admins and holds their rows until the
	// transaction ends, so two admins demoting each other at once can't
	// both pass the last-admin check.
	LockAdmins(ctx context.Context, siteID uuid.UUID) ([]uuid.UUID, error)

	InsertInvitation(ctx context.Context, i Invitation) error
	InvitationByID(ctx context.Context, id uuid.UUID) (Invitation, error)
	// Invitations lists a site's invitations, newest first.
	Invitations(ctx context.Context, siteID uuid.UUID, limit int) ([]Invitation, error)
	// UseInvitation spends an open invitation in one statement, and reports
	// false when it was not open.
	UseInvitation(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	// WithdrawInvitation reports false when the invitation was not open.
	WithdrawInvitation(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
}

// InTx runs fn inside one transaction. pgdb.Transactor makes one from a pool.
type InTx func(ctx context.Context, fn func(tx pgdb.DB) error) error

// Business keeps sites and roles.
type Business struct {
	log    *slog.Logger
	storer Storer
	audit  *auditbus.Business
	users  *userbus.Business
	inTx   InTx

	// hub is belfry's public address, which the default probe targets
	// include.
	hub      string
	onProbes []func(siteID uuid.UUID)

	// wifiKey encrypts saved Wi-Fi passwords (wifi.go); nil when belfry
	// has none.
	wifiKey *seal.Keyring
}

// New is a Business. It makes whoever claims the bootstrap an owner, in the
// claim's own transaction. hub is belfry's public address.
func New(log *slog.Logger, storer Storer, audit *auditbus.Business, users *userbus.Business, inTx InTx, hub string) *Business {
	b := &Business{log: log, storer: storer, audit: audit, users: users, inTx: inTx, hub: hub}
	users.OnBootstrapClaim(b.grantFirstOwner)
	return b
}

func (b *Business) grantFirstOwner(ctx context.Context, tx pgdb.DB, now time.Time, p userbus.Person) error {
	return b.storer.WithTx(tx).PutMembership(ctx, Membership{PersonID: p.ID, Role: RoleOwner, GrantedAt: now})
}

// Access reads what person may do.
func (b *Business) Access(ctx context.Context, personID uuid.UUID) (Access, error) {
	ms, err := b.storer.MembershipsOf(ctx, personID)
	if err != nil {
		return Access{}, fmt.Errorf("reading roles: %w", err)
	}

	a := Access{Roles: make(map[uuid.UUID]Role, len(ms))}
	for _, m := range ms {
		if m.Role == RoleOwner {
			a.Owner = true
			continue
		}
		a.Roles[m.SiteID] = m.Role
	}
	return a, nil
}

// Sites lists the sites person may see, by name.
func (b *Business) Sites(ctx context.Context, a Access) ([]Site, error) {
	ids := a.Sites()
	if ids != nil && len(ids) == 0 {
		return nil, nil
	}

	sites, err := b.storer.Sites(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("listing sites: %w", err)
	}
	return sites, nil
}

// Site reads a site person may see. A site they may not see is ErrNotFound,
// so the answer doesn't say whether it exists.
func (b *Business) Site(ctx context.Context, a Access, id uuid.UUID) (Site, error) {
	if !a.CanView(id) {
		return Site{}, ErrNotFound
	}

	s, err := b.storer.SiteByID(ctx, id)
	if err != nil {
		return Site{}, fmt.Errorf("reading a site: %w", err)
	}
	return s, nil
}

// People is who holds a role at a site: its own members, and the owners,
// who hold one everywhere.
type People struct {
	Members []Member
	Owners  []Member
}

// People lists a site's members and the deployment's owners.
func (b *Business) People(ctx context.Context, a Access, siteID uuid.UUID) (People, error) {
	if !a.CanView(siteID) {
		return People{}, ErrNotFound
	}

	members, err := b.storer.Members(ctx, siteID)
	if err != nil {
		return People{}, fmt.Errorf("listing members: %w", err)
	}

	owners, err := b.storer.Owners(ctx)
	if err != nil {
		return People{}, fmt.Errorf("listing owners: %w", err)
	}

	return People{Members: members, Owners: owners}, nil
}

// NewSite is what CreateSite needs.
type NewSite struct {
	Name     string
	TimeZone string // an IANA name; empty means UTC
}

// CreateSite makes a site. Only an owner may.
func (b *Business) CreateSite(ctx context.Context, now time.Time, actor userbus.Person, a Access, ns NewSite) (Site, error) {
	if !a.Owner {
		return Site{}, ErrForbidden
	}

	name, err := checkName(ns.Name)
	if err != nil {
		return Site{}, err
	}

	tz := strings.TrimSpace(ns.TimeZone)
	if tz == "" {
		tz = "UTC"
	}
	if _, err := time.LoadLocation(tz); err != nil || tz == "Local" {
		return Site{}, fmt.Errorf("%w: %q is not a time zone; use a name like Europe/Berlin", ErrInvalid, tz)
	}

	s := Site{ID: uuid.NewV7(), Name: name, TimeZone: tz, CreatedAt: now}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		if err := b.storer.WithTx(tx).InsertSite(ctx, s); err != nil {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.SiteCreate,
			SiteID:     s.ID,
			ObjectType: "site",
			ObjectID:   s.ID.String(),
			After:      auditbus.JSON(map[string]string{"name": s.Name, "time_zone": s.TimeZone}),
		})
	})
	if err != nil {
		return Site{}, fmt.Errorf("creating a site: %w", err)
	}

	return s, nil
}

// ArchiveSite takes a site out of use. Only an owner may. Its history stays.
func (b *Business) ArchiveSite(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.Owner:
		return ErrForbidden
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		archived, err := b.storer.WithTx(tx).ArchiveSite(ctx, siteID, now)
		if err != nil || !archived {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.SiteArchive,
			SiteID:     siteID,
			ObjectType: "site",
			ObjectID:   siteID.String(),
		})
	})
	if err != nil {
		return fmt.Errorf("archiving a site: %w", err)
	}

	return nil
}

// checkName is a site's name as it is kept: trimmed, not empty, not too
// long, and printable.
func checkName(raw string) (string, error) {
	name := strings.TrimSpace(raw)

	switch {
	case name == "":
		return "", fmt.Errorf("%w: a site needs a name", ErrInvalid)
	case len([]rune(name)) > maxNameLen:
		return "", fmt.Errorf("%w: a site's name is at most %d characters", ErrInvalid, maxNameLen)
	case strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return "", fmt.Errorf("%w: a site's name can't hold control characters", ErrInvalid)
	}

	return name, nil
}

func personActor(p userbus.Person) auditbus.Actor {
	return auditbus.Actor{Kind: auditbus.ActorPerson, ID: p.ID.String(), Label: p.Label()}
}

// Invite offers role at a site to email, and returns the invitation and the
// token its link carries. The caller mails the link; the token is not kept.
//
// The person is made now, if new, rather than when the link is followed:
// following it means signing in, and only a person can be sent a code.
// A person with no role sees nothing, so making one early gives nothing
// away.
func (b *Business) Invite(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID uuid.UUID, email string, role Role) (Invitation, string, error) {
	switch {
	case !a.CanView(siteID):
		return Invitation{}, "", ErrNotFound
	case !a.CanAdmin(siteID):
		return Invitation{}, "", ErrForbidden
	case !role.SiteRole():
		return Invitation{}, "", fmt.Errorf("%w: an invitation is for an admin or a viewer", ErrInvalid)
	}

	email, err := userbus.NormaliseEmail(email)
	if err != nil {
		return Invitation{}, "", fmt.Errorf("%w: that doesn't look like an email address", ErrInvalid)
	}

	if _, err := b.users.EnsurePerson(ctx, now, email, ""); err != nil {
		return Invitation{}, "", fmt.Errorf("making the invited person: %w", err)
	}

	cred := credential.Mint()
	inv := Invitation{
		ID:        cred.ID,
		SiteID:    siteID,
		Email:     email,
		Role:      role,
		Hash:      cred.Hash,
		CreatedBy: actor.ID,
		CreatedAt: now,
		ExpiresAt: now.Add(invitationLife),
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		if err := b.storer.WithTx(tx).InsertInvitation(ctx, inv); err != nil {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.InvitationCreate,
			SiteID:     siteID,
			ObjectType: "invitation",
			ObjectID:   inv.ID.String(),
			After:      auditbus.JSON(map[string]string{"email": email, "role": role.String()}),
		})
	})
	if err != nil {
		return Invitation{}, "", fmt.Errorf("inviting: %w", err)
	}

	return inv, cred.String(), nil
}

// Invitations lists a site's recent invitations, newest first.
func (b *Business) Invitations(ctx context.Context, a Access, siteID uuid.UUID) ([]Invitation, error) {
	if !a.CanView(siteID) {
		return nil, ErrNotFound
	}

	invs, err := b.storer.Invitations(ctx, siteID, 50)
	if err != nil {
		return nil, fmt.Errorf("listing invitations: %w", err)
	}
	return invs, nil
}

// WithdrawInvitation stops an open invitation from working.
func (b *Business) WithdrawInvitation(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID, invitationID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	}

	inv, err := b.storer.InvitationByID(ctx, invitationID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && inv.SiteID != siteID):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("reading an invitation: %w", err)
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		withdrawn, err := b.storer.WithTx(tx).WithdrawInvitation(ctx, invitationID, now)
		if err != nil || !withdrawn {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(actor),
			Verb:       auditbus.InvitationWithdraw,
			SiteID:     siteID,
			ObjectType: "invitation",
			ObjectID:   invitationID.String(),
			Before:     auditbus.JSON(map[string]string{"email": inv.Email, "role": inv.Role.String()}),
		})
	})
	if err != nil {
		return fmt.Errorf("withdrawing an invitation: %w", err)
	}

	return nil
}

// Invitation reads the open invitation token is for. Any token that is
// malformed, wrong, used, withdrawn or expired is ErrNotFound, whichever it
// was.
func (b *Business) Invitation(ctx context.Context, now time.Time, token string) (Invitation, Site, error) {
	id, secret, err := credential.Split(token)
	if err != nil {
		return Invitation{}, Site{}, ErrNotFound
	}

	inv, err := b.storer.InvitationByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return Invitation{}, Site{}, ErrNotFound
	case err != nil:
		return Invitation{}, Site{}, fmt.Errorf("reading an invitation: %w", err)
	case !credential.Verify(inv.Hash, secret), !inv.Open(now):
		return Invitation{}, Site{}, ErrNotFound
	}

	s, err := b.storer.SiteByID(ctx, inv.SiteID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Invitation{}, Site{}, ErrNotFound
	case err != nil:
		return Invitation{}, Site{}, fmt.Errorf("reading a site: %w", err)
	case !s.ArchivedAt.IsZero():
		return Invitation{}, Site{}, ErrNotFound
	}

	return inv, s, nil
}

// AcceptInvitation gives p the invitation's role at its site. p must be the
// person it was sent to. If p already holds a role there, the invitation's
// replaces it: the admin who sent it chose it more recently.
func (b *Business) AcceptInvitation(ctx context.Context, now time.Time, p userbus.Person, token string) (Site, error) {
	inv, site, err := b.Invitation(ctx, now, token)
	if err != nil {
		return Site{}, err
	}

	if !strings.EqualFold(inv.Email, p.Email) {
		return Site{}, ErrWrongPerson
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		// The claim first, in one statement: two tabs accepting at once
		// grant once.
		used, err := store.UseInvitation(ctx, inv.ID, now)
		switch {
		case err != nil:
			return err
		case !used:
			return ErrNotFound
		}

		entry := auditbus.Entry{
			Actor:      personActor(p),
			Verb:       auditbus.MembershipGrant,
			SiteID:     inv.SiteID,
			ObjectType: "membership",
			ObjectID:   p.ID.String(),
			After:      auditbus.JSON(map[string]string{"role": inv.Role.String()}),
			Reason:     "accepted invitation " + inv.ID.String(),
		}

		// The last-admin rule holds here too: a site's only admin who
		// invites their own address as a viewer and accepts would
		// otherwise leave it with none, which ChangeRole refuses.
		admins, err := store.LockAdmins(ctx, inv.SiteID)
		if err != nil {
			return err
		}

		before, err := store.Membership(ctx, p.ID, inv.SiteID)
		switch {
		case err == nil && before.Role == RoleAdmin && inv.Role != RoleAdmin && len(admins) <= 1:
			return ErrLastAdmin
		case err == nil:
			entry.Verb = auditbus.MembershipChange
			entry.Before = auditbus.JSON(map[string]string{"role": before.Role.String()})
		case !errors.Is(err, ErrNotFound):
			return err
		}

		err = store.PutMembership(ctx, Membership{
			PersonID:  p.ID,
			SiteID:    inv.SiteID,
			Role:      inv.Role,
			GrantedBy: inv.CreatedBy,
			GrantedAt: now,
		})
		if err != nil {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, entry)
	})
	if err != nil {
		return Site{}, fmt.Errorf("accepting an invitation: %w", err)
	}

	return site, nil
}

// ChangeRole changes the role person holds at a site.
func (b *Business) ChangeRole(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID, personID uuid.UUID, role Role) error {
	if !role.SiteRole() {
		return fmt.Errorf("%w: a site's roles are admin and viewer", ErrInvalid)
	}

	return b.changeMembership(ctx, actor, a, siteID, personID, &role, now)
}

// Revoke takes away the role person holds at a site.
func (b *Business) Revoke(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID, personID uuid.UUID) error {
	return b.changeMembership(ctx, actor, a, siteID, personID, nil, now)
}

// changeMembership changes the role to *role, or takes it away when role is
// nil. Both answer to the last-admin rule.
func (b *Business) changeMembership(ctx context.Context, actor userbus.Person, a Access, siteID, personID uuid.UUID, role *Role, now time.Time) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		admins, err := store.LockAdmins(ctx, siteID)
		if err != nil {
			return err
		}

		before, err := store.Membership(ctx, personID, siteID)
		if err != nil {
			return err
		}

		losesAdmin := before.Role == RoleAdmin && (role == nil || *role != RoleAdmin)
		if losesAdmin && len(admins) <= 1 && !a.Owner {
			return ErrLastAdmin
		}

		entry := auditbus.Entry{
			Actor:      personActor(actor),
			SiteID:     siteID,
			ObjectType: "membership",
			ObjectID:   personID.String(),
			Before:     auditbus.JSON(map[string]string{"role": before.Role.String()}),
		}

		switch {
		case role == nil:
			entry.Verb = auditbus.MembershipRevoke
			err = store.DeleteMembership(ctx, personID, siteID)
		case *role == before.Role:
			return nil
		default:
			entry.Verb = auditbus.MembershipChange
			entry.After = auditbus.JSON(map[string]string{"role": role.String()})
			err = store.PutMembership(ctx, Membership{
				PersonID: personID, SiteID: siteID, Role: *role, GrantedBy: actor.ID, GrantedAt: now,
			})
		}
		if err != nil {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, entry)
	})
	if err != nil {
		return fmt.Errorf("changing a role: %w", err)
	}

	return nil
}
