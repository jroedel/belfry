// Package sitedb keeps sitebus's sites, memberships and invitations in
// Postgres (migration 0004_sites).
package sitedb

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is sitebus.Storer on Postgres.
type Store struct {
	db pgdb.DB
}

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store { return &Store{db: db} }

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) sitebus.Storer { return &Store{db: tx} }

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return sitebus.ErrNotFound
	}
	return err
}

// nullable is a uuid column's value: NULL for the zero UUID.
func nullable(id uuid.UUID) any {
	if id == (uuid.UUID{}) {
		return nil
	}
	return id
}

func orZero(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.UUID{}
	}
	return *id
}

func orZeroTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func (s *Store) InsertSite(ctx context.Context, site sitebus.Site) error {
	_, err := s.db.Exec(ctx,
		"INSERT INTO site (id, name, time_zone, created_at) VALUES ($1, $2, $3, $4)",
		site.ID, site.Name, site.TimeZone, site.CreatedAt)

	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" && pgErr.ConstraintName == "site_name" {
		return sitebus.ErrNameTaken
	}
	return err
}

const siteColumns = "id, name, time_zone, created_at, archived_at"

func scanSite(row pgx.Row) (sitebus.Site, error) {
	var (
		site     sitebus.Site
		archived *time.Time
	)
	err := row.Scan(&site.ID, &site.Name, &site.TimeZone, &site.CreatedAt, &archived)
	site.CreatedAt, site.ArchivedAt = site.CreatedAt.UTC(), orZeroTime(archived)
	return site, notFound(err)
}

func (s *Store) SiteByID(ctx context.Context, id uuid.UUID) (sitebus.Site, error) {
	return scanSite(s.db.QueryRow(ctx, "SELECT "+siteColumns+" FROM site WHERE id = $1", id))
}

func (s *Store) Sites(ctx context.Context, ids []uuid.UUID) ([]sitebus.Site, error) {
	query, args := "SELECT "+siteColumns+" FROM site WHERE archived_at IS NULL ORDER BY lower(name)", []any(nil)
	if ids != nil {
		query = "SELECT " + siteColumns + " FROM site WHERE archived_at IS NULL AND id = ANY($1) ORDER BY lower(name)"
		args = []any{ids}
	}

	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sites []sitebus.Site
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

func (s *Store) ArchiveSite(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx,
		"UPDATE site SET archived_at = $2 WHERE id = $1 AND archived_at IS NULL", id, now)
	return tag.RowsAffected() == 1, err
}

// UpdateHold reads the site's hold on sentinel versions (migration 0012):
// "" for none.
func (s *Store) UpdateHold(ctx context.Context, siteID uuid.UUID) (string, error) {
	var hold *string
	if err := s.db.QueryRow(ctx, "SELECT update_hold FROM site WHERE id = $1", siteID).Scan(&hold); err != nil {
		return "", notFound(err)
	}
	if hold == nil {
		return "", nil
	}
	return *hold, nil
}

func (s *Store) ClaudeMaySwitch(ctx context.Context, siteID uuid.UUID) (bool, error) {
	var on bool
	if err := s.db.QueryRow(ctx, "SELECT claude_may_switch FROM site WHERE id = $1", siteID).Scan(&on); err != nil {
		return false, notFound(err)
	}
	return on, nil
}

func (s *Store) SetClaudeMaySwitch(ctx context.Context, siteID uuid.UUID, on bool) error {
	tag, err := s.db.Exec(ctx, "UPDATE site SET claude_may_switch = $2 WHERE id = $1", siteID, on)
	if err == nil && tag.RowsAffected() == 0 {
		return sitebus.ErrNotFound
	}
	return err
}

func (s *Store) Places(ctx context.Context, siteID uuid.UUID) ([]string, error) {
	var places []string
	if err := s.db.QueryRow(ctx, "SELECT places FROM site WHERE id = $1", siteID).Scan(&places); err != nil {
		return nil, notFound(err)
	}
	return places, nil
}

func (s *Store) SetPlaces(ctx context.Context, siteID uuid.UUID, places []string) error {
	if places == nil {
		places = []string{}
	}
	tag, err := s.db.Exec(ctx, "UPDATE site SET places = $2 WHERE id = $1", siteID, places)
	if err == nil && tag.RowsAffected() == 0 {
		return sitebus.ErrNotFound
	}
	return err
}

func (s *Store) SetUpdateHold(ctx context.Context, siteID uuid.UUID, version string) error {
	var v any
	if version != "" {
		v = version
	}
	tag, err := s.db.Exec(ctx, "UPDATE site SET update_hold = $2 WHERE id = $1", siteID, v)
	if err == nil && tag.RowsAffected() == 0 {
		return sitebus.ErrNotFound
	}
	return err
}

// Probes reads the site's probe targets (migration 0006). An archived site
// still has them; a missing site is ErrNotFound.
func (s *Store) Probes(ctx context.Context, siteID uuid.UUID) (*wire.Probes, error) {
	var raw []byte
	if err := s.db.QueryRow(ctx, "SELECT probes FROM site WHERE id = $1", siteID).Scan(&raw); err != nil {
		return nil, notFound(err)
	}
	if raw == nil {
		return nil, nil
	}

	var p wire.Probes
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) SetProbes(ctx context.Context, siteID uuid.UUID, p *wire.Probes) error {
	var raw any
	if p != nil {
		body, err := json.Marshal(p)
		if err != nil {
			return err
		}
		raw = body
	}

	tag, err := s.db.Exec(ctx, "UPDATE site SET probes = $2 WHERE id = $1", siteID, raw)
	if err == nil && tag.RowsAffected() == 0 {
		return sitebus.ErrNotFound
	}
	return err
}

const membershipColumns = "person_id, site_id, role, granted_by, granted_at"

func scanMembership(row pgx.Row) (sitebus.Membership, error) {
	var (
		m        sitebus.Membership
		site, by *uuid.UUID
		role     string
	)
	if err := row.Scan(&m.PersonID, &site, &role, &by, &m.GrantedAt); err != nil {
		return m, notFound(err)
	}

	r, err := sitebus.ParseRole(role)
	m.SiteID, m.GrantedBy, m.Role, m.GrantedAt = orZero(site), orZero(by), r, m.GrantedAt.UTC()
	return m, err
}

func (s *Store) MembershipsOf(ctx context.Context, personID uuid.UUID) ([]sitebus.Membership, error) {
	rows, err := s.db.Query(ctx, "SELECT "+membershipColumns+" FROM membership WHERE person_id = $1", personID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ms []sitebus.Membership
	for rows.Next() {
		m, err := scanMembership(rows)
		if err != nil {
			return nil, err
		}
		ms = append(ms, m)
	}
	return ms, rows.Err()
}

func (s *Store) Membership(ctx context.Context, personID, siteID uuid.UUID) (sitebus.Membership, error) {
	return scanMembership(s.db.QueryRow(ctx,
		"SELECT "+membershipColumns+" FROM membership WHERE person_id = $1 AND site_id = $2", personID, siteID))
}

// members lists people and roles; where is the condition on membership m.
func (s *Store) members(ctx context.Context, where string, args ...any) ([]sitebus.Member, error) {
	rows, err := s.db.Query(ctx, `
		SELECT p.id, p.email, p.name, p.disabled, p.created_at, m.role, m.granted_at
		FROM membership m JOIN person p ON p.id = m.person_id
		WHERE `+where+`
		ORDER BY lower(p.email)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []sitebus.Member
	for rows.Next() {
		var (
			m    sitebus.Member
			role string
		)
		if err := rows.Scan(&m.Person.ID, &m.Person.Email, &m.Person.Name, &m.Person.Disabled, &m.Person.CreatedAt, &role, &m.GrantedAt); err != nil {
			return nil, err
		}
		if m.Role, err = sitebus.ParseRole(role); err != nil {
			return nil, err
		}
		m.Person.CreatedAt, m.GrantedAt = m.Person.CreatedAt.UTC(), m.GrantedAt.UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) Members(ctx context.Context, siteID uuid.UUID) ([]sitebus.Member, error) {
	return s.members(ctx, "m.site_id = $1", siteID)
}

func (s *Store) Owners(ctx context.Context) ([]sitebus.Member, error) {
	return s.members(ctx, "m.site_id IS NULL")
}

// PutMembership is one statement either way. The two ON CONFLICT targets
// name the two partial unique indexes: one role per person per site, and
// one owner row per person.
func (s *Store) PutMembership(ctx context.Context, m sitebus.Membership) error {
	if m.Role == sitebus.RoleOwner {
		_, err := s.db.Exec(ctx, `
			INSERT INTO membership (person_id, site_id, role, granted_by, granted_at)
			VALUES ($1, NULL, 'owner', $2, $3)
			ON CONFLICT (person_id) WHERE site_id IS NULL DO NOTHING`,
			m.PersonID, nullable(m.GrantedBy), m.GrantedAt)
		return err
	}

	_, err := s.db.Exec(ctx, `
		INSERT INTO membership (person_id, site_id, role, granted_by, granted_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (person_id, site_id) WHERE site_id IS NOT NULL
		DO UPDATE SET role = excluded.role, granted_by = excluded.granted_by, granted_at = excluded.granted_at`,
		m.PersonID, m.SiteID, m.Role.String(), nullable(m.GrantedBy), m.GrantedAt)
	return err
}

func (s *Store) DeleteMembership(ctx context.Context, personID, siteID uuid.UUID) error {
	_, err := s.db.Exec(ctx, "DELETE FROM membership WHERE person_id = $1 AND site_id = $2", personID, siteID)
	return err
}

func (s *Store) LockAdmins(ctx context.Context, siteID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.db.Query(ctx,
		"SELECT person_id FROM membership WHERE site_id = $1 AND role = 'admin' FOR UPDATE", siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

func (s *Store) InsertInvitation(ctx context.Context, i sitebus.Invitation) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO invitation (id, site_id, email, role, hash, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		i.ID, i.SiteID, i.Email, i.Role.String(), i.Hash, i.CreatedBy, i.CreatedAt, i.ExpiresAt)
	return err
}

const invitationColumns = "id, site_id, email, role, hash, created_by, created_at, expires_at, used_at, withdrawn_at"

func scanInvitation(row pgx.Row) (sitebus.Invitation, error) {
	var (
		i               sitebus.Invitation
		role            string
		used, withdrawn *time.Time
	)
	if err := row.Scan(&i.ID, &i.SiteID, &i.Email, &role, &i.Hash, &i.CreatedBy, &i.CreatedAt, &i.ExpiresAt, &used, &withdrawn); err != nil {
		return i, notFound(err)
	}

	r, err := sitebus.ParseRole(role)
	i.Role, i.UsedAt, i.WithdrawnAt = r, orZeroTime(used), orZeroTime(withdrawn)
	i.CreatedAt, i.ExpiresAt = i.CreatedAt.UTC(), i.ExpiresAt.UTC()
	return i, err
}

func (s *Store) InvitationByID(ctx context.Context, id uuid.UUID) (sitebus.Invitation, error) {
	return scanInvitation(s.db.QueryRow(ctx, "SELECT "+invitationColumns+" FROM invitation WHERE id = $1", id))
}

func (s *Store) Invitations(ctx context.Context, siteID uuid.UUID, limit int) ([]sitebus.Invitation, error) {
	rows, err := s.db.Query(ctx,
		"SELECT "+invitationColumns+" FROM invitation WHERE site_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2",
		siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []sitebus.Invitation
	for rows.Next() {
		i, err := scanInvitation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) UseInvitation(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE invitation SET used_at = $2
		WHERE id = $1 AND used_at IS NULL AND withdrawn_at IS NULL AND expires_at > $2`, id, now)
	return tag.RowsAffected() == 1, err
}

func (s *Store) WithdrawInvitation(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE invitation SET withdrawn_at = $2
		WHERE id = $1 AND used_at IS NULL AND withdrawn_at IS NULL AND expires_at > $2`, id, now)
	return tag.RowsAffected() == 1, err
}
