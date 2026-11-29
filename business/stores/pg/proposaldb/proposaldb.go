// Package proposaldb keeps proposalbus's proposals in Postgres (migration
// 0024_proposals).
package proposaldb

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is proposalbus.Storer on Postgres.
type Store struct {
	db pgdb.DB
}

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store { return &Store{db: db} }

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) proposalbus.Storer { return &Store{db: tx} }

const columns = `id, site_id, sentinel_id, kind, params, reasoning, effect, needs_password, undeclared,
	by_kind, by_id, by_label, on_behalf_of, created_at, expires_at, state, decided_at, decided_by, decided_label,
	note, changed, stance_id, result`

func scan(row pgx.Row) (proposalbus.Proposal, error) {
	var (
		p                 proposalbus.Proposal
		sentinel, stance  *uuid.UUID
		kind, state, by   string
		params            []byte
		decidedAt         *time.Time
		decidedBy, dLabel string
	)
	err := row.Scan(&p.ID, &p.SiteID, &sentinel, &kind, &params, &p.Reasoning, &p.Effect, &p.NeedsPassword, &p.Undeclared,
		&by, &p.By.ID, &p.By.Label, &p.By.OnBehalfOf, &p.CreatedAt, &p.ExpiresAt, &state, &decidedAt, &decidedBy, &dLabel,
		&p.Note, &p.Changed, &stance, &p.Result)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, proposalbus.ErrNotFound
	}
	if err != nil {
		return p, err
	}
	p.Kind, p.State = proposalbus.MustParseKind(kind), proposalbus.MustParseState(state)
	p.By.Kind = auditbus.MustParseActorKind(by)
	p.Params, p.CreatedAt, p.ExpiresAt = jsontext.Value(params), p.CreatedAt.UTC(), p.ExpiresAt.UTC()
	if sentinel != nil {
		p.SentinelID = *sentinel
	}
	if stance != nil {
		p.StanceID = *stance
	}
	if decidedAt != nil {
		p.DecidedAt = decidedAt.UTC()
		p.DecidedBy = auditbus.Actor{Kind: auditbus.ActorPerson, ID: decidedBy, Label: dLabel}
	}
	return p, nil
}

func nullable(id uuid.UUID) any {
	if id == (uuid.UUID{}) {
		return nil
	}
	return id
}

func (s *Store) Insert(ctx context.Context, p proposalbus.Proposal) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO proposal (id, site_id, sentinel_id, kind, params, reasoning, effect, needs_password, undeclared,
			by_kind, by_id, by_label, on_behalf_of, created_at, expires_at, state, stance_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		p.ID, p.SiteID, nullable(p.SentinelID), p.Kind.String(), string(p.Params), p.Reasoning, p.Effect, p.NeedsPassword, p.Undeclared,
		p.By.Kind.String(), p.By.ID, p.By.Label, p.By.OnBehalfOf, p.CreatedAt, p.ExpiresAt, p.State.String(), nullable(p.StanceID))
	return err
}

func (s *Store) ByID(ctx context.Context, id uuid.UUID) (proposalbus.Proposal, error) {
	return scan(s.db.QueryRow(ctx, "SELECT "+columns+" FROM proposal WHERE id = $1", id))
}

func (s *Store) List(ctx context.Context, siteID uuid.UUID, limit int) ([]proposalbus.Proposal, error) {
	rows, err := s.db.Query(ctx, "SELECT "+columns+" FROM proposal WHERE site_id = $1 ORDER BY created_at DESC LIMIT $2", siteID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (proposalbus.Proposal, error) { return scan(r) })
}

// Decide moves a waiting proposal to p's state, with its decision: a
// single statement, so two admins deciding at once can't both win.
func (s *Store) Decide(ctx context.Context, p proposalbus.Proposal) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE proposal SET state = $2, decided_at = $3, decided_by = $4, decided_label = $5, note = $6,
			changed = $7, stance_id = coalesce($8, stance_id), result = $9
		WHERE id = $1 AND state = 'proposed'`,
		p.ID, p.State.String(), p.DecidedAt, p.DecidedBy.ID, p.DecidedBy.Label, p.Note, p.Changed, nullable(p.StanceID), p.Result)
	return tag.RowsAffected() == 1, err
}

// overtaken is the condition on a waiting proposal row p that its site or
// sentinel has moved past it: a stance started after it; for a stop, the
// stance to stop has ended; for a declared state, a newer version was
// approved. A settings proposal is checked when it is approved.
const overtaken = `(p.sentinel_id IS NOT NULL AND EXISTS (
		SELECT 1 FROM stance s WHERE s.sentinel_id = p.sentinel_id AND s.created_at > p.created_at))
	OR (p.kind = 'stop' AND NOT EXISTS (
		SELECT 1 FROM stance s WHERE s.id = p.stance_id AND s.ended_at IS NULL))
	OR (p.kind = 'declared' AND EXISTS (
		SELECT 1 FROM declared_version v WHERE v.site_id = p.site_id AND v.version > (p.params->>'base')::int))`

func (s *Store) Overtaken(ctx context.Context, p proposalbus.Proposal) (bool, error) {
	var over bool
	err := s.db.QueryRow(ctx, "SELECT "+overtaken+" FROM proposal p WHERE p.id = $1", p.ID).Scan(&over)
	return over, err
}

func (s *Store) ExpireDue(ctx context.Context, now time.Time) ([]proposalbus.Proposal, error) {
	rows, err := s.db.Query(ctx, `
		UPDATE proposal p SET state = 'expired', decided_at = $1,
			result = CASE WHEN p.expires_at <= $1 THEN 'not decided within 24 hours'
				WHEN p.kind = 'declared' THEN 'overtaken: another version of the declared state was approved since'
				ELSE 'overtaken: the sentinel started another stance, or the stance to stop ended' END
		WHERE p.state = 'proposed' AND (p.expires_at <= $1 OR `+overtaken+`)
		RETURNING `+columns, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (proposalbus.Proposal, error) { return scan(r) })
}
