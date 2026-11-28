package userdb

import (
	"context"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/userbus"
)

func (s *Store) InsertAuthCode(ctx context.Context, c userbus.AuthCode) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO oauth_code (id, person_id, hash, client_id, client_name, redirect_uri, challenge, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		c.ID, c.PersonID, c.Hash, c.ClientID, c.ClientName, c.RedirectURI, c.Challenge, c.CreatedAt, c.ExpiresAt)
	return err
}

// ClaimAuthCode spends the code in one statement: two redemptions at once
// can't both succeed.
func (s *Store) ClaimAuthCode(ctx context.Context, id uuid.UUID, now time.Time) (userbus.AuthCode, error) {
	var c userbus.AuthCode
	err := s.db.QueryRow(ctx, `
		UPDATE oauth_code SET used_at = $2
		WHERE id = $1 AND used_at IS NULL AND expires_at > $2
		RETURNING id, person_id, hash, client_id, client_name, redirect_uri, challenge, created_at, expires_at`, id, now).
		Scan(&c.ID, &c.PersonID, &c.Hash, &c.ClientID, &c.ClientName, &c.RedirectURI, &c.Challenge, &c.CreatedAt, &c.ExpiresAt)
	c.UsedAt = now
	return c, notFound(err)
}
