package alertdb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/alertbus"
)

// The mail's tables (migration 0015_alert_mail).

// audience is, for the site named by site (a parameter or a column),
// everyone who may see it and whether they are subscribed: by choice, or
// else by default (owners and the site's admins). Disabled people are left
// out.
func audience(site string) string {
	return strings.ReplaceAll(audienceSQL, "{site}", site)
}

const audienceSQL = `
	SELECT p.id AS person_id, p.email, p.name,
		(o.person_id IS NOT NULL OR m.role = 'admin') AS admin,
		coalesce(sub.subscribed, o.person_id IS NOT NULL OR m.role = 'admin') AS subscribed
	FROM person p
	LEFT JOIN membership o ON o.person_id = p.id AND o.role = 'owner'
	LEFT JOIN membership m ON m.person_id = p.id AND m.site_id = {site}
	LEFT JOIN alert_subscription sub ON sub.person_id = p.id AND sub.site_id = {site}
	WHERE NOT p.disabled AND (o.person_id IS NOT NULL OR m.person_id IS NOT NULL)`

func (s *Store) Unnotified(ctx context.Context) ([]alertbus.Alert, error) {
	return s.collect(ctx, "SELECT "+alertColumns+alertFrom+"WHERE a.notified_at IS NULL ORDER BY a.opened_at")
}

func (s *Store) Subscribers(ctx context.Context, siteID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.db.Query(ctx, "SELECT person_id FROM ("+audience("$1")+") x WHERE subscribed ORDER BY person_id", siteID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// Notified makes the deliveries and marks the alert seen, in one
// statement, so a failure leaves neither and the next minute tries again.
func (s *Store) Notified(ctx context.Context, alertID uuid.UUID, at time.Time, people []uuid.UUID) error {
	if people == nil {
		people = []uuid.UUID{}
	}
	_, err := s.db.Exec(ctx, `
		WITH d AS (
			INSERT INTO alert_delivery (alert_id, person_id)
			SELECT $1, unnest($3::uuid[])
			ON CONFLICT DO NOTHING
		)
		UPDATE alert SET notified_at = $2 WHERE id = $1 AND notified_at IS NULL`, alertID, at, people)
	return err
}

func (s *Store) Pending(ctx context.Context, since time.Time) ([]alertbus.Pending, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+alertColumns+`, st.name, st.time_zone,
			p.id, p.email, p.name,
			coalesce(aud.subscribed, false), coalesce(aud.admin, false),
			q.start_minute, q.end_minute,
			d.opened_sent_at, d.last_sent_at, d.reminders, d.cleared_sent_at
		FROM alert_delivery d
		JOIN alert a ON a.id = d.alert_id
		JOIN sentinel s ON s.id = a.sentinel_id
		JOIN site st ON st.id = a.site_id
		JOIN person p ON p.id = d.person_id
		LEFT JOIN person pa ON pa.id = a.acknowledged_by
		LEFT JOIN alert_quiet q ON q.person_id = d.person_id
		LEFT JOIN LATERAL (
			SELECT x.subscribed, x.admin FROM (`+audience("a.site_id")+`) x WHERE x.person_id = d.person_id
		) aud ON true
		WHERE a.opened_at >= $1 AND st.archived_at IS NULL
			AND (d.opened_sent_at IS NULL
				OR (a.cleared_at IS NOT NULL AND d.cleared_sent_at IS NULL)
				OR (a.cleared_at IS NULL AND a.acknowledged_at IS NULL AND d.reminders < 2))
		ORDER BY a.opened_at, d.person_id`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (alertbus.Pending, error) {
		var (
			p                         alertbus.Pending
			rule                      string
			ackAt, cleared            *time.Time
			notified, clearedNote     *time.Time
			ackBy                     *uuid.UUID
			qStart, qEnd              *int
			openedSent, last, clrSent *time.Time
		)
		a := &p.Alert
		err := row.Scan(&a.ID, &a.SiteID, &a.SentinelID, &a.SentinelName, &rule, &a.Episode, &a.Urgent, &a.Summary,
			&a.OpenedAt, &a.LastEventAt, &ackAt, &ackBy, &a.AcknowledgedByLabel,
			&cleared, &a.Reminders, &notified, &clearedNote, &a.Flaps,
			&p.SiteName, &p.TimeZone, &p.PersonID, &p.Email, &p.Name, &p.Subscribed, &p.Admin,
			&qStart, &qEnd, &openedSent, &last, &p.Reminders, &clrSent)
		if err != nil {
			return p, err
		}
		if a.Rule, err = alertbus.ParseRule(rule); err != nil {
			return p, err
		}
		a.OpenedAt, a.LastEventAt = a.OpenedAt.UTC(), a.LastEventAt.UTC()
		a.AcknowledgedAt, a.ClearedAt = utc(ackAt), utc(cleared)
		a.NotifiedAt, a.ClearedNotifiedAt = utc(notified), utc(clearedNote)
		if ackBy != nil {
			a.AcknowledgedBy = *ackBy
		}
		if qStart != nil && qEnd != nil {
			p.Quiet = &alertbus.Quiet{Start: *qStart, End: *qEnd}
		}
		p.OpenedSentAt, p.LastSentAt, p.ClearedSentAt = utc(openedSent), utc(last), utc(clrSent)
		return p, nil
	})
}

func (s *Store) MarkSent(ctx context.Context, alertID, personID uuid.UUID, m alertbus.Mark, at time.Time) error {
	var set string
	switch m {
	case alertbus.MarkOpened:
		set = "opened_sent_at = $3, last_sent_at = $3"
	case alertbus.MarkReminder:
		set = "reminders = reminders + 1, last_sent_at = $3"
	case alertbus.MarkCleared:
		set = "cleared_sent_at = $3"
	case alertbus.MarkOpenedAndCleared:
		set = "opened_sent_at = $3, last_sent_at = $3, cleared_sent_at = $3"
	default:
		return fmt.Errorf("%q is not a mark", m.String())
	}
	_, err := s.db.Exec(ctx, "UPDATE alert_delivery SET "+set+" WHERE alert_id = $1 AND person_id = $2", alertID, personID, at)
	return err
}

func (s *Store) EpisodeEvents(ctx context.Context, sentinelID uuid.UUID, episode string, limit int) ([]alertbus.Event, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+eventColumns+`
		FROM event e JOIN sentinel s ON s.id = e.sentinel_id
		WHERE e.sentinel_id = $1 AND e.episode = $2 AND e.at >= now() - interval '30 days'
		ORDER BY e.at DESC, e.seq DESC LIMIT $3`, sentinelID, episode, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanEvent)
}

func (s *Store) InsertAckLink(ctx context.Context, l alertbus.AckLink) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO alert_ack_link (id, alert_id, person_id, hash, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, l.ID, l.AlertID, l.PersonID, l.Hash, l.CreatedAt, l.ExpiresAt)
	return err
}

func (s *Store) AckLink(ctx context.Context, id uuid.UUID) (alertbus.AckLink, alertbus.LinkView, error) {
	var (
		l       alertbus.AckLink
		v       alertbus.LinkView
		used    *time.Time
		alertID uuid.UUID
	)
	err := s.db.QueryRow(ctx, `
		SELECT l.id, l.alert_id, l.person_id, l.hash, l.created_at, l.expires_at, l.used_at,
			st.name, p.id, p.email, p.name, p.disabled
		FROM alert_ack_link l
		JOIN alert a ON a.id = l.alert_id
		JOIN site st ON st.id = a.site_id
		JOIN person p ON p.id = l.person_id
		WHERE l.id = $1`, id).Scan(&l.ID, &alertID, &l.PersonID, &l.Hash, &l.CreatedAt, &l.ExpiresAt, &used,
		&v.SiteName, &v.Person.ID, &v.Person.Email, &v.Person.Name, &v.Person.Disabled)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return l, v, alertbus.ErrNotFound
	case err != nil:
		return l, v, err
	}
	l.AlertID, l.UsedAt = alertID, utc(used)
	l.CreatedAt, l.ExpiresAt = l.CreatedAt.UTC(), l.ExpiresAt.UTC()
	if v.Alert, err = s.Alert(ctx, alertID); err != nil {
		return l, v, err
	}
	return l, v, nil
}

func (s *Store) UseAckLink(ctx context.Context, id uuid.UUID, at time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, "UPDATE alert_ack_link SET used_at = $2 WHERE id = $1 AND used_at IS NULL AND expires_at > $2", id, at)
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) Subscriptions(ctx context.Context, personID uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := s.db.Query(ctx, "SELECT site_id, subscribed FROM alert_subscription WHERE person_id = $1", personID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]bool{}
	for rows.Next() {
		var (
			site uuid.UUID
			on   bool
		)
		if err := rows.Scan(&site, &on); err != nil {
			return nil, err
		}
		out[site] = on
	}
	return out, rows.Err()
}

func (s *Store) SetSubscription(ctx context.Context, personID, siteID uuid.UUID, on bool, at time.Time) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO alert_subscription (person_id, site_id, subscribed, changed_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (person_id, site_id) DO UPDATE SET subscribed = $3, changed_at = $4`, personID, siteID, on, at)
	return err
}

func (s *Store) Quiet(ctx context.Context, personID uuid.UUID) (*alertbus.Quiet, error) {
	var q alertbus.Quiet
	err := s.db.QueryRow(ctx, "SELECT start_minute, end_minute FROM alert_quiet WHERE person_id = $1", personID).Scan(&q.Start, &q.End)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return &q, nil
}

func (s *Store) SetQuiet(ctx context.Context, personID uuid.UUID, q *alertbus.Quiet) error {
	if q == nil {
		_, err := s.db.Exec(ctx, "DELETE FROM alert_quiet WHERE person_id = $1", personID)
		return err
	}
	_, err := s.db.Exec(ctx, `
		INSERT INTO alert_quiet (person_id, start_minute, end_minute) VALUES ($1, $2, $3)
		ON CONFLICT (person_id) DO UPDATE SET start_minute = $2, end_minute = $3`, personID, q.Start, q.End)
	return err
}
