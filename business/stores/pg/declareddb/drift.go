package declareddb

import (
	"context"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/declaredbus"
)

// Drift's queries (migration 0018_drift), and the reports drift is checked
// against.

func (s *Store) Currents(ctx context.Context) ([]declaredbus.Version, error) {
	rows, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (v.site_id) `+versionColumns+`, v.doc
		FROM declared_version v JOIN site ON site.id = v.site_id LEFT JOIN person p ON p.id = v.approved_by
		WHERE site.archived_at IS NULL
		ORDER BY v.site_id, v.version DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.Version, error) {
		return scanVersion(row, true)
	})
}

func (s *Store) SiteSentinels(ctx context.Context, siteID uuid.UUID) ([]declaredbus.SentinelRef, error) {
	rows, err := s.db.Query(ctx, "SELECT id, name, retired_at IS NOT NULL FROM sentinel WHERE site_id = $1", siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.SentinelRef, error) {
		var r declaredbus.SentinelRef
		return r, row.Scan(&r.ID, &r.Name, &r.Retired)
	})
}

func (s *Store) LatestLinks(ctx context.Context, siteID uuid.UUID) ([]declaredbus.LinkRow, error) {
	rows, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (sentinel_id, iface) sentinel_id, iface, at, state
		FROM link WHERE site_id = $1`+notWalking("link")+`
		ORDER BY sentinel_id, iface, at DESC, seq DESC`, siteID)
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

func (s *Store) ProbeObservations(ctx context.Context, siteID uuid.UUID, since time.Time) ([]declaredbus.ObservationRow, error) {
	rows, err := s.db.Query(ctx, `
		SELECT sentinel_id, iface, metric, target, at, mean FROM observation
		WHERE site_id = $1 AND at >= $2 AND metric LIKE 'probe.%'`+notWalking("observation")+`
		ORDER BY at`, siteID, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (declaredbus.ObservationRow, error) {
		var r declaredbus.ObservationRow
		err := row.Scan(&r.Sentinel, &r.Iface, &r.Metric, &r.Target, &r.At, &r.Mean)
		r.At = r.At.UTC()
		return r, err
	})
}

// notWalking leaves out what tbl's sentinel reported while it was
// carried about on a walkabout (docs/04): its links, scans and probes then
// describe the rooms it was carried through, not the place it is
// declared at, so neither drift nor a draft of the declared state reads
// them.
func notWalking(tbl string) string {
	return ` AND NOT EXISTS (SELECT 1 FROM stance w WHERE w.sentinel_id = ` + tbl + `.sentinel_id
		AND w.kind = 'walkabout' AND ` + tbl + `.at >= w.created_at AND ` + tbl + `.at <= coalesce(w.ended_at, w.until))`
}

// driftColumns are a drift's, with its sentinel's name, for a query on
// "drift d JOIN sentinel s ON s.id = d.sentinel_id".
const driftColumns = `d.id, d.site_id, d.sentinel_id, s.name, d.part, d.item_key, d.iface, d.item, d.field,
	d.declared, d.observed, d.version, d.opened_at, d.last_seen_at, d.cleared_at, d.clear_reason`

func scanDrift(row pgx.CollectableRow) (declaredbus.Drift, error) {
	var (
		d       declaredbus.Drift
		part    string
		cleared *time.Time
	)
	err := row.Scan(&d.ID, &d.SiteID, &d.SentinelID, &d.SentinelName, &part, &d.Key, &d.Iface, &d.Item, &d.Field,
		&d.Declared, &d.Observed, &d.Version, &d.OpenedAt, &d.LastSeenAt, &cleared, &d.ClearReason)
	if err != nil {
		return d, err
	}
	if d.Part, err = declaredbus.ParsePart(part); err != nil {
		return d, err
	}
	d.OpenedAt, d.LastSeenAt = d.OpenedAt.UTC(), d.LastSeenAt.UTC()
	if cleared != nil {
		d.ClearedAt = cleared.UTC()
	}
	return d, nil
}

func (s *Store) OpenDrift(ctx context.Context, siteID uuid.UUID) ([]declaredbus.Drift, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+driftColumns+` FROM drift d JOIN sentinel s ON s.id = d.sentinel_id
		WHERE d.site_id = $1 AND d.cleared_at IS NULL`, siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDrift)
}

func (s *Store) InsertDrift(ctx context.Context, d declaredbus.Drift) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		INSERT INTO drift (id, site_id, sentinel_id, part, item_key, iface, item, field, declared, observed, version, opened_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
		ON CONFLICT (site_id, part, item_key, field) WHERE cleared_at IS NULL DO NOTHING`,
		d.ID, d.SiteID, d.SentinelID, d.Part.String(), d.Key, d.Iface, d.Item, d.Field, d.Declared, d.Observed, d.Version, d.OpenedAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) TouchDrift(ctx context.Context, id uuid.UUID, at time.Time, observed string) error {
	_, err := s.db.Exec(ctx, "UPDATE drift SET last_seen_at = $2, observed = $3 WHERE id = $1 AND cleared_at IS NULL", id, at, observed)
	return err
}

func (s *Store) ClearDrift(ctx context.Context, id uuid.UUID, at time.Time, reason string) (bool, error) {
	tag, err := s.db.Exec(ctx, "UPDATE drift SET cleared_at = $2, clear_reason = $3 WHERE id = $1 AND cleared_at IS NULL", id, at, reason)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) Drifts(ctx context.Context, siteID uuid.UUID, since time.Time, limit int) ([]declaredbus.Drift, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+driftColumns+` FROM drift d JOIN sentinel s ON s.id = d.sentinel_id
		WHERE d.site_id = $1 AND (d.cleared_at IS NULL OR d.cleared_at >= $2)
		ORDER BY d.cleared_at IS NULL DESC, d.opened_at DESC LIMIT $3`, siteID, since, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDrift)
}

func (s *Store) OpenDriftCounts(ctx context.Context) (map[uuid.UUID]int, error) {
	rows, err := s.db.Query(ctx, "SELECT site_id, count(*) FROM drift WHERE cleared_at IS NULL GROUP BY site_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]int{}
	for rows.Next() {
		var (
			site uuid.UUID
			n    int
		)
		if err := rows.Scan(&site, &n); err != nil {
			return nil, err
		}
		out[site] = n
	}
	return out, rows.Err()
}

func (s *Store) InsertEvent(ctx context.Context, e declaredbus.Event) error {
	var body any
	if len(e.Body) > 0 {
		body = e.Body
	}
	_, err := s.db.Exec(ctx, `
		INSERT INTO event (sentinel_id, site_id, at, seq, iface, target, type, body, episode)
		VALUES ($1, $2, $3, 0, $4, $5, $6, $7, $8)`,
		e.SentinelID, e.SiteID, e.At, e.Iface, e.Target, e.Type, body, e.Episode)
	return err
}

func (s *Store) RecentEpisode(ctx context.Context, siteID uuid.UUID, episode string, since time.Time) (bool, error) {
	var found bool
	err := s.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM event WHERE site_id = $1 AND episode = $2 AND at >= $3)`, siteID, episode, since).Scan(&found)
	return found, err
}
