// Package alertdb keeps alertbus's alerts and each site's alert rules in
// Postgres (migration 0014_alerts), and reads the events and sentinels the
// rules work from.
package alertdb

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is alertbus.Storer on Postgres.
type Store struct{ db pgdb.DB }

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store { return &Store{db: db} }

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) alertbus.Storer { return &Store{db: tx} }

func (s *Store) Sentinels(ctx context.Context) ([]alertbus.SentinelState, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, site_id, name, health, last_seen_at,
			coalesce(reported_stance->>'id', ''), coalesce(reported_stance->>'stance', ''),
			(reported_stance->>'until')::timestamptz,
			CASE WHEN failing_at = last_seen_at THEN failing END
		FROM sentinel
		WHERE retired_at IS NULL AND last_seen_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (alertbus.SentinelState, error) {
		var (
			st      alertbus.SentinelState
			until   *time.Time
			failing []byte
		)
		err := row.Scan(&st.ID, &st.SiteID, &st.Name, &st.Health, &st.LastSeenAt, &st.StanceID, &st.Stance, &until, &failing)
		if err != nil {
			return st, err
		}
		st.LastSeenAt = st.LastSeenAt.UTC()
		if until != nil {
			st.StanceUntil = until.UTC()
		}
		if failing != nil {
			err = json.Unmarshal(failing, &st.Failing)
		}
		return st, err
	})
}

// eventColumns are an event's, with its sentinel's name, for a query on
// "event e JOIN sentinel s".
const eventColumns = "e.sentinel_id, e.site_id, s.name, e.type, e.iface, e.target, e.episode, e.body, e.at"

func scanEvent(row pgx.CollectableRow) (alertbus.Event, error) {
	var (
		ev   alertbus.Event
		body []byte
	)
	err := row.Scan(&ev.SentinelID, &ev.SiteID, &ev.SentinelName, &ev.Type, &ev.Iface, &ev.Target, &ev.Episode, &body, &ev.At)
	ev.Body, ev.At = body, ev.At.UTC()
	return ev, err
}

func (s *Store) LatestInEpisodes(ctx context.Context, prefix string, since time.Time) ([]alertbus.Event, error) {
	rows, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (e.sentinel_id, e.episode) `+eventColumns+`
		FROM event e JOIN sentinel s ON s.id = e.sentinel_id
		WHERE e.at >= $1 AND starts_with(e.episode, $2) AND s.retired_at IS NULL
		ORDER BY e.sentinel_id, e.episode, e.at DESC, e.seq DESC`, since, prefix)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanEvent)
}

func (s *Store) EventsOfType(ctx context.Context, types []string, since time.Time) ([]alertbus.Event, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+eventColumns+`
		FROM event e JOIN sentinel s ON s.id = e.sentinel_id
		WHERE e.at >= $1 AND e.type = ANY($2) AND s.retired_at IS NULL
		ORDER BY e.at`, since, types)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanEvent)
}

func (s *Store) RecoveredSince(ctx context.Context, sentinel uuid.UUID, suffix string, since time.Time) (bool, error) {
	var found bool
	err := s.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM event
		WHERE sentinel_id = $1 AND type IN ('probe.recovered', 'probe.stopped') AND at > $3
			AND starts_with(episode, 'probe:') AND right(episode, length($2)) = $2)`,
		sentinel, suffix, since).Scan(&found)
	return found, err
}

func (s *Store) SiteRules(ctx context.Context) (map[uuid.UUID]alertbus.Rules, error) {
	rows, err := s.db.Query(ctx, "SELECT id, alert_rules FROM site WHERE alert_rules IS NOT NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]alertbus.Rules{}
	for rows.Next() {
		var (
			id  uuid.UUID
			raw []byte
		)
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		r := alertbus.DefaultRules()
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

func (s *Store) Rules(ctx context.Context, siteID uuid.UUID) (*alertbus.Rules, error) {
	var raw []byte
	err := s.db.QueryRow(ctx, "SELECT alert_rules FROM site WHERE id = $1", siteID).Scan(&raw)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, alertbus.ErrNotFound
	case err != nil:
		return nil, err
	case raw == nil:
		return nil, nil
	}
	r := alertbus.DefaultRules()
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) SetRules(ctx context.Context, siteID uuid.UUID, r *alertbus.Rules) error {
	var raw any
	if r != nil {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw = b
	}
	tag, err := s.db.Exec(ctx, "UPDATE site SET alert_rules = $2 WHERE id = $1", siteID, raw)
	if err == nil && tag.RowsAffected() == 0 {
		return alertbus.ErrNotFound
	}
	return err
}

func (s *Store) OpenAlert(ctx context.Context, a alertbus.Alert) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		INSERT INTO alert (id, site_id, sentinel_id, rule, episode, urgent, summary, opened_at, last_event_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (rule, sentinel_id, episode) WHERE cleared_at IS NULL DO NOTHING`,
		a.ID, a.SiteID, a.SentinelID, a.Rule.String(), a.Episode, a.Urgent, a.Summary, a.OpenedAt, a.LastEventAt)
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) Reopen(ctx context.Context, r alertbus.Rule, sentinel uuid.UUID, episode string, since, lastEventAt time.Time) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := s.db.QueryRow(ctx, `
		UPDATE alert SET cleared_at = NULL, cleared_notified_at = NULL, flaps = flaps + 1,
			last_event_at = greatest(last_event_at, $5)
		WHERE id = (SELECT id FROM alert WHERE rule = $1 AND sentinel_id = $2 AND episode = $3 AND cleared_at >= $4
				ORDER BY cleared_at DESC LIMIT 1)
			AND cleared_at IS NOT NULL
			AND NOT EXISTS (SELECT 1 FROM alert WHERE rule = $1 AND sentinel_id = $2 AND episode = $3 AND cleared_at IS NULL)
		RETURNING id`,
		r.String(), sentinel, episode, since, lastEventAt).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return id, false, nil
	}
	return id, err == nil, err
}

func (s *Store) Ever(ctx context.Context, r alertbus.Rule, sentinel uuid.UUID, episode string) (bool, error) {
	var ever bool
	err := s.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM alert WHERE rule = $1 AND sentinel_id = $2 AND episode = $3)`,
		r.String(), sentinel, episode).Scan(&ever)
	return ever, err
}

// alertColumns are an alert's, with its sentinel's name and who
// acknowledged it, for "alert a JOIN sentinel s LEFT JOIN person p".
const alertColumns = `a.id, a.site_id, a.sentinel_id, s.name, a.rule, a.episode, a.urgent, a.summary,
	a.opened_at, a.last_event_at, a.acknowledged_at, a.acknowledged_by, coalesce(nullif(p.name, ''), p.email, ''),
	a.cleared_at, a.reminders, a.notified_at, a.cleared_notified_at, a.flaps`

const alertFrom = ` FROM alert a JOIN sentinel s ON s.id = a.sentinel_id LEFT JOIN person p ON p.id = a.acknowledged_by `

func scanAlert(row pgx.Row) (alertbus.Alert, error) {
	var (
		a                     alertbus.Alert
		rule                  string
		ackAt, cleared        *time.Time
		notified, clearedNote *time.Time
		ackBy                 *uuid.UUID
	)
	err := row.Scan(&a.ID, &a.SiteID, &a.SentinelID, &a.SentinelName, &rule, &a.Episode, &a.Urgent, &a.Summary,
		&a.OpenedAt, &a.LastEventAt, &ackAt, &ackBy, &a.AcknowledgedByLabel,
		&cleared, &a.Reminders, &notified, &clearedNote, &a.Flaps)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, alertbus.ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.Rule, err = alertbus.ParseRule(rule)
	a.OpenedAt, a.LastEventAt = a.OpenedAt.UTC(), a.LastEventAt.UTC()
	a.AcknowledgedAt, a.ClearedAt = utc(ackAt), utc(cleared)
	a.NotifiedAt, a.ClearedNotifiedAt = utc(notified), utc(clearedNote)
	if ackBy != nil {
		a.AcknowledgedBy = *ackBy
	}
	return a, err
}

func utc(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func (s *Store) collect(ctx context.Context, sql string, args ...any) ([]alertbus.Alert, error) {
	rows, err := s.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (alertbus.Alert, error) { return scanAlert(row) })
}

func (s *Store) Open(ctx context.Context) ([]alertbus.Alert, error) {
	return s.collect(ctx, "SELECT "+alertColumns+alertFrom+"WHERE a.cleared_at IS NULL")
}

func (s *Store) Touch(ctx context.Context, id uuid.UUID, lastEventAt time.Time) error {
	_, err := s.db.Exec(ctx, "UPDATE alert SET last_event_at = greatest(last_event_at, $2) WHERE id = $1", id, lastEventAt)
	return err
}

func (s *Store) Clear(ctx context.Context, id uuid.UUID, at time.Time) error {
	_, err := s.db.Exec(ctx, "UPDATE alert SET cleared_at = $2 WHERE id = $1 AND cleared_at IS NULL", id, at)
	return err
}

func (s *Store) Acknowledge(ctx context.Context, id, by uuid.UUID, at time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE alert SET acknowledged_at = $3, acknowledged_by = $2
		WHERE id = $1 AND acknowledged_at IS NULL AND cleared_at IS NULL`, id, by, at)
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) Alert(ctx context.Context, id uuid.UUID) (alertbus.Alert, error) {
	return scanAlert(s.db.QueryRow(ctx, "SELECT "+alertColumns+alertFrom+"WHERE a.id = $1", id))
}

func (s *Store) SiteAlerts(ctx context.Context, siteID uuid.UUID, since time.Time, limit int) ([]alertbus.Alert, error) {
	return s.collect(ctx, "SELECT "+alertColumns+alertFrom+`
		WHERE a.site_id = $1 AND (a.cleared_at IS NULL OR a.opened_at >= $2)
		ORDER BY (a.cleared_at IS NULL) DESC, a.opened_at DESC LIMIT $3`, siteID, since, limit)
}

func (s *Store) OpenCounts(ctx context.Context) (map[uuid.UUID]int, error) {
	rows, err := s.db.Query(ctx, "SELECT site_id, count(*) FROM alert WHERE cleared_at IS NULL GROUP BY site_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]int{}
	for rows.Next() {
		var (
			id uuid.UUID
			n  int
		)
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}
