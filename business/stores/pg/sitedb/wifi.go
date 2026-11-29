package sitedb

import (
	"context"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/sitebus"
)

func (s *Store) WiFiPasswords(ctx context.Context, siteID uuid.UUID) ([]sitebus.SavedPassword, error) {
	rows, err := s.db.Query(ctx, `
		SELECT w.ssid, w.set_by,
			CASE WHEN p.name = '' THEN p.email ELSE p.name || ' <' || p.email || '>' END,
			w.set_at
		FROM wifi_password w JOIN person p ON p.id = w.set_by
		WHERE w.site_id = $1
		ORDER BY w.ssid`, siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (sitebus.SavedPassword, error) {
		var p sitebus.SavedPassword
		err := r.Scan(&p.SSID, &p.SetBy, &p.SetByLabel, &p.SetAt)
		p.SetAt = p.SetAt.UTC()
		return p, err
	})
}

func (s *Store) WiFiPassword(ctx context.Context, siteID uuid.UUID, ssid string) (sitebus.StoredPassword, error) {
	p := sitebus.StoredPassword{SiteID: siteID, SSID: ssid}
	err := s.db.QueryRow(ctx, `
		SELECT key_id, nonce, ciphertext, set_by, set_at FROM wifi_password WHERE site_id = $1 AND ssid = $2`,
		siteID, ssid).Scan(&p.KeyID, &p.Nonce, &p.Ciphertext, &p.SetBy, &p.SetAt)
	return p, notFound(err)
}

func (s *Store) SetWiFiPassword(ctx context.Context, p sitebus.StoredPassword) (bool, error) {
	// xmax is 0 for a row this statement inserted, and not for one it
	// updated: whether a password was replaced, in one statement.
	var replaced bool
	err := s.db.QueryRow(ctx, `
		INSERT INTO wifi_password (site_id, ssid, key_id, nonce, ciphertext, set_by, set_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (site_id, ssid) DO UPDATE
			SET key_id = $3, nonce = $4, ciphertext = $5, set_by = $6, set_at = $7
		RETURNING xmax <> 0`,
		p.SiteID, p.SSID, p.KeyID, p.Nonce, p.Ciphertext, p.SetBy, p.SetAt).Scan(&replaced)
	return replaced, err
}

func (s *Store) DeleteWiFiPassword(ctx context.Context, siteID uuid.UUID, ssid string) (bool, error) {
	tag, err := s.db.Exec(ctx, "DELETE FROM wifi_password WHERE site_id = $1 AND ssid = $2", siteID, ssid)
	return tag.RowsAffected() == 1, err
}
