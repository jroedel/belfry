package userdb

import (
	"context"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/userbus"
)

const keyColumns = "id, person_id, name, client_id, hash, created_at, last_used_at, revoked_at"

func scanKey(row pgx.Row) (userbus.Key, error) {
	var (
		k             userbus.Key
		used, revoked *time.Time
	)
	if err := row.Scan(&k.ID, &k.PersonID, &k.Name, &k.ClientID, &k.Hash, &k.CreatedAt, &used, &revoked); err != nil {
		return k, notFound(err)
	}

	k.CreatedAt = k.CreatedAt.UTC()
	if used != nil {
		k.LastUsedAt = used.UTC()
	}
	if revoked != nil {
		k.RevokedAt = revoked.UTC()
	}
	return k, nil
}

func (s *Store) InsertKey(ctx context.Context, k userbus.Key) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO mcp_key (id, person_id, name, client_id, hash, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		k.ID, k.PersonID, k.Name, k.ClientID, k.Hash, k.CreatedAt)
	return err
}

func (s *Store) KeyByID(ctx context.Context, id uuid.UUID) (userbus.Key, error) {
	return scanKey(s.db.QueryRow(ctx, "SELECT "+keyColumns+" FROM mcp_key WHERE id = $1", id))
}

func (s *Store) Keys(ctx context.Context, personID uuid.UUID) ([]userbus.Key, error) {
	rows, err := s.db.Query(ctx, "SELECT "+keyColumns+" FROM mcp_key WHERE person_id = $1 ORDER BY created_at DESC", personID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (userbus.Key, error) { return scanKey(row) })
}

func (s *Store) RevokeKey(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, "UPDATE mcp_key SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL", id, now)
	return tag.RowsAffected() == 1, err
}

func (s *Store) TouchKey(ctx context.Context, id uuid.UUID, now time.Time) error {
	_, err := s.db.Exec(ctx, "UPDATE mcp_key SET last_used_at = $2 WHERE id = $1", id, now)
	return err
}
