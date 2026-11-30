// Package declareddb keeps declaredbus's versions and drafts in Postgres
// (migration 0016_declared).
package declareddb

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is declaredbus.Storer on Postgres.
type Store struct{ db pgdb.DB }

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store { return &Store{db: db} }

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) declaredbus.Storer { return &Store{db: tx} }

// versionColumns are a version's, with its approver's label, for a query
// on "declared_version v LEFT JOIN person p ON p.id = v.approved_by".
const versionColumns = "v.site_id, v.version, v.approved_at, v.approved_by, coalesce(nullif(p.name, ''), p.email, ''), v.note"

func scanVersion(row pgx.Row, withDoc bool) (declaredbus.Version, error) {
	var (
		v   declaredbus.Version
		doc []byte
		by  *uuid.UUID
	)
	dest := []any{&v.SiteID, &v.Number, &v.ApprovedAt, &by, &v.ApprovedByLabel, &v.Note}
	if withDoc {
		dest = append(dest, &doc)
	}
	if err := row.Scan(dest...); err != nil {
		return declaredbus.Version{}, err
	}
	v.ApprovedAt = v.ApprovedAt.UTC()
	if by != nil {
		v.ApprovedBy = *by
	}
	if withDoc {
		if err := json.Unmarshal(doc, &v.Doc); err != nil {
			return declaredbus.Version{}, err
		}
	}
	return v, nil
}

func (s *Store) Current(ctx context.Context, siteID uuid.UUID) (declaredbus.Version, error) {
	v, err := scanVersion(s.db.QueryRow(ctx, `
		SELECT `+versionColumns+`, v.doc FROM declared_version v LEFT JOIN person p ON p.id = v.approved_by
		WHERE v.site_id = $1 ORDER BY v.version DESC LIMIT 1`, siteID), true)
	if errors.Is(err, pgx.ErrNoRows) {
		return declaredbus.Version{SiteID: siteID}, nil
	}
	return v, err
}

func (s *Store) Version(ctx context.Context, siteID uuid.UUID, number int) (declaredbus.Version, error) {
	v, err := scanVersion(s.db.QueryRow(ctx, `
		SELECT `+versionColumns+`, v.doc FROM declared_version v LEFT JOIN person p ON p.id = v.approved_by
		WHERE v.site_id = $1 AND v.version = $2`, siteID, number), true)
	if errors.Is(err, pgx.ErrNoRows) {
		return declaredbus.Version{}, sitebus.ErrNotFound
	}
	return v, err
}

func (s *Store) Versions(ctx context.Context, siteID uuid.UUID) ([]declaredbus.Version, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+versionColumns+` FROM declared_version v LEFT JOIN person p ON p.id = v.approved_by
		WHERE v.site_id = $1 ORDER BY v.version DESC`, siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.Version, error) {
		return scanVersion(row, false)
	})
}

func (s *Store) InsertVersion(ctx context.Context, v declaredbus.Version) (bool, error) {
	doc, err := json.Marshal(v.Doc)
	if err != nil {
		return false, err
	}
	// A taken number is someone else's approval of the same base: ON
	// CONFLICT turns it into "not inserted" rather than an error that would
	// spoil the transaction.
	tag, err := s.db.Exec(ctx, `
		INSERT INTO declared_version (site_id, version, doc, approved_at, approved_by, note)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (site_id, version) DO NOTHING`,
		v.SiteID, v.Number, doc, v.ApprovedAt, v.ApprovedBy, v.Note)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) Draft(ctx context.Context, siteID uuid.UUID) (declaredbus.Draft, error) {
	var (
		d             declaredbus.Draft
		doc, findings []byte
		madeBy        *uuid.UUID
	)
	err := s.db.QueryRow(ctx, `
		SELECT d.site_id, d.base_version, d.doc, d.findings, d.made_at, d.made_by, coalesce(nullif(p.name, ''), p.email, '')
		FROM declared_draft d LEFT JOIN person p ON p.id = d.made_by WHERE d.site_id = $1`, siteID).
		Scan(&d.SiteID, &d.Base, &doc, &findings, &d.MadeAt, &madeBy, &d.MadeByLabel)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return declaredbus.Draft{}, declaredbus.ErrNoDraft
	case err != nil:
		return declaredbus.Draft{}, err
	}
	if madeBy != nil {
		d.MadeBy = *madeBy
	}
	if err := json.Unmarshal(doc, &d.Doc); err != nil {
		return declaredbus.Draft{}, err
	}
	if err := json.Unmarshal(findings, &d.Findings); err != nil {
		return declaredbus.Draft{}, err
	}
	d.MadeAt, d.Saved = d.MadeAt.UTC(), true
	return d, nil
}

func (s *Store) SaveDraft(ctx context.Context, d declaredbus.Draft) error {
	doc, err := json.Marshal(d.Doc)
	if err != nil {
		return err
	}
	findings, err := json.Marshal(d.Findings, json.FormatNilSliceAsNull(false))
	if err != nil {
		return err
	}
	var madeBy *uuid.UUID
	if d.MadeBy != (uuid.UUID{}) {
		madeBy = &d.MadeBy
	}
	_, err = s.db.Exec(ctx, `
		INSERT INTO declared_draft (site_id, base_version, doc, findings, made_at, made_by)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (site_id) DO UPDATE SET base_version = $2, doc = $3, findings = $4, made_at = $5, made_by = $6`,
		d.SiteID, d.Base, doc, findings, d.MadeAt, madeBy)
	return err
}

func (s *Store) DeleteDraft(ctx context.Context, siteID uuid.UUID) (bool, error) {
	tag, err := s.db.Exec(ctx, "DELETE FROM declared_draft WHERE site_id = $1", siteID)
	return tag.RowsAffected() == 1, err
}

func (s *Store) Sentinels(ctx context.Context, siteID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.db.Query(ctx, "SELECT id FROM sentinel WHERE site_id = $1", siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

func (s *Store) Earliest(ctx context.Context, siteID uuid.UUID, since time.Time) (time.Time, error) {
	// An interface whose link hasn't changed since before the window has
	// been reporting all along: its last row before since counts as since.
	var t *time.Time
	err := s.db.QueryRow(ctx, `
		SELECT least(
			(SELECT min(at) FROM link WHERE site_id = $1 AND at >= $2),
			(SELECT min(at) FROM scan WHERE site_id = $1 AND at >= $2),
			(SELECT $2::timestamptz WHERE EXISTS (SELECT 1 FROM link WHERE site_id = $1 AND at < $2)))`,
		siteID, since).Scan(&t)
	if err != nil || t == nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func (s *Store) Links(ctx context.Context, siteID uuid.UUID, since time.Time) ([]declaredbus.LinkRow, error) {
	rows, err := s.db.Query(ctx, `
		SELECT sentinel_id, iface, $2::timestamptz, state FROM (
			SELECT DISTINCT ON (l.sentinel_id, l.iface) l.sentinel_id, l.iface, l.state
			FROM link l WHERE l.site_id = $1 AND l.at < $2
			ORDER BY l.sentinel_id, l.iface, l.at DESC, l.seq DESC
		) before
		UNION ALL
		SELECT sentinel_id, iface, at, state FROM link WHERE site_id = $1 AND at >= $2
		ORDER BY 1, 2, 3`, siteID, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.LinkRow, error) {
		var (
			r     declaredbus.LinkRow
			state []byte
		)
		err := row.Scan(&r.Sentinel, &r.Iface, &r.At, &state)
		r.At, r.State = r.At.UTC(), state
		return r, err
	})
}

func (s *Store) Scans(ctx context.Context, siteID uuid.UUID, since time.Time) ([]declaredbus.ScanRow, error) {
	rows, err := s.db.Query(ctx, `
		SELECT sentinel_id, iface, at, aps FROM scan WHERE site_id = $1 AND at >= $2`+notWalking("scan")+` ORDER BY at`, siteID, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.ScanRow, error) {
		var (
			r   declaredbus.ScanRow
			aps []byte
		)
		err := row.Scan(&r.Sentinel, &r.Iface, &r.At, &aps)
		r.At, r.APs = r.At.UTC(), aps
		return r, err
	})
}

func (s *Store) Ports(ctx context.Context, siteID uuid.UUID, since time.Time) ([]declaredbus.PortRow, error) {
	rows, err := s.db.Query(ctx, `
		SELECT sentinel_id, iface, at, heard FROM port_heard WHERE site_id = $1 AND at >= $2`+notWalking("port_heard")+` ORDER BY at, seq`, siteID, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.PortRow, error) {
		var (
			r     declaredbus.PortRow
			heard []byte
		)
		err := row.Scan(&r.Sentinel, &r.Iface, &r.At, &heard)
		r.At, r.Heard = r.At.UTC(), heard
		return r, err
	})
}
