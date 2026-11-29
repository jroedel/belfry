package sentineldb

import (
	"context"
	"encoding/json/jsontext"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

const stanceColumns = `id, sentinel_id, site_id, kind, params, sealed, until, audit_id, by_kind, by_id, by_label, on_behalf_of,
	reason, created_at, accepted_at, stop_requested_at, ended_at, end_reason`

func scanStance(row pgx.Row) (sentinelbus.Stance, error) {
	var (
		st                      sentinelbus.Stance
		kind, byKind            string
		params                  []byte
		accepted, stopAt, ended *time.Time
	)
	err := row.Scan(&st.ID, &st.SentinelID, &st.SiteID, &kind, &params, &st.Sealed, &st.Until, &st.AuditID,
		&byKind, &st.By.ID, &st.By.Label, &st.By.OnBehalfOf, &st.Reason, &st.CreatedAt, &accepted, &stopAt, &ended, &st.EndReason)
	if err != nil {
		return st, notFound(err)
	}
	// A kind this binary doesn't know (a newer one's, after a rollback)
	// stays unknown rather than failing the read.
	_ = st.Kind.UnmarshalText([]byte(kind))
	_ = st.By.Kind.UnmarshalText([]byte(byKind))
	if params != nil {
		st.Params = jsontext.Value(params)
	}
	st.AcceptedAt, st.StopRequestedAt, st.EndedAt = deref(accepted), deref(stopAt), deref(ended)
	return st, nil
}

func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func (s *Store) InsertStance(ctx context.Context, st sentinelbus.Stance) error {
	var params any
	if len(st.Params) > 0 {
		params = string(st.Params)
	}
	_, err := s.db.Exec(ctx, `
		INSERT INTO stance (id, sentinel_id, site_id, kind, params, sealed, until, audit_id, by_kind, by_id, by_label,
			on_behalf_of, reason, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		st.ID, st.SentinelID, st.SiteID, st.Kind.String(), params, st.Sealed, st.Until, st.AuditID,
		st.By.Kind.String(), st.By.ID, st.By.Label, st.By.OnBehalfOf, st.Reason, st.CreatedAt)
	return err
}

func (s *Store) StanceByID(ctx context.Context, id uuid.UUID) (sentinelbus.Stance, error) {
	return scanStance(s.db.QueryRow(ctx, "SELECT "+stanceColumns+" FROM stance WHERE id = $1", id))
}

func (s *Store) LiveStance(ctx context.Context, sentinelID uuid.UUID) (sentinelbus.Stance, error) {
	return scanStance(s.db.QueryRow(ctx, "SELECT "+stanceColumns+" FROM stance WHERE sentinel_id = $1 AND ended_at IS NULL", sentinelID))
}

func (s *Store) LiveStances(ctx context.Context, siteID uuid.UUID) ([]sentinelbus.Stance, error) {
	rows, err := s.db.Query(ctx, "SELECT "+stanceColumns+" FROM stance WHERE site_id = $1 AND ended_at IS NULL", siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (sentinelbus.Stance, error) { return scanStance(r) })
}

func (s *Store) CountStancesBy(ctx context.Context, sentinelID uuid.UUID, by auditbus.ActorKind, kind wire.Stance, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `
		SELECT count(*) FROM stance
		WHERE sentinel_id = $1 AND by_kind = $2 AND created_at >= $3 AND ($4 = '' OR kind = $4)`,
		sentinelID, by.String(), since, kind.String()).Scan(&n)
	return n, err
}

// AcceptStance records the sentinel's yes, and forgets the sealed password:
// the sentinel has it now, and belfry needn't keep a second copy.
func (s *Store) AcceptStance(ctx context.Context, id uuid.UUID, at time.Time) error {
	_, err := s.db.Exec(ctx, `
		UPDATE stance SET accepted_at = coalesce(accepted_at, $2), sealed = NULL
		WHERE id = $1 AND ended_at IS NULL`, id, at)
	return err
}

func (s *Store) RequestStop(ctx context.Context, id uuid.UUID, at time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE stance SET stop_requested_at = $2
		WHERE id = $1 AND ended_at IS NULL AND stop_requested_at IS NULL`, id, at)
	return tag.RowsAffected() == 1, err
}

func (s *Store) EndStance(ctx context.Context, id uuid.UUID, at time.Time, reason string) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE stance SET ended_at = $2, end_reason = $3, sealed = NULL
		WHERE id = $1 AND ended_at IS NULL`, id, at, reason)
	return tag.RowsAffected() == 1, err
}
