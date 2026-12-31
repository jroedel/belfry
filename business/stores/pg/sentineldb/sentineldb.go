// Package sentineldb keeps sentinelbus's sentinels, their keys and codes,
// and what they report, in Postgres (migration 0005_sentinels).
package sentineldb

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is sentinelbus.Storer on Postgres.
type Store struct {
	db pgdb.DB
}

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store { return &Store{db: db} }

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) sentinelbus.Storer { return &Store{db: tx} }

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return sentinelbus.ErrNotFound
	}
	return err
}

func pgCode(err error) (string, string) {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pgErr.Code, pgErr.ConstraintName
	}
	return "", ""
}

func orZeroTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func (s *Store) InsertEnrolmentCode(ctx context.Context, c sentinelbus.EnrolmentCode) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO enrolment_code (id, site_id, hash, name, profile, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		c.ID, c.SiteID, c.Hash, c.Name, c.Profile.String(), c.CreatedBy, c.CreatedAt, c.ExpiresAt)
	return err
}

func (s *Store) NameInUse(ctx context.Context, siteID uuid.UUID, name string, now time.Time) (bool, error) {
	var taken bool
	err := s.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM sentinel WHERE site_id = $1 AND name = $2 AND retired_at IS NULL)
		    OR EXISTS (SELECT 1 FROM enrolment_code WHERE site_id = $1 AND name = $2 AND used_at IS NULL AND expires_at > $3)`,
		siteID, name, now).Scan(&taken)
	return taken, err
}

func (s *Store) ClaimEnrolmentCode(ctx context.Context, hash []byte, sentinelID uuid.UUID, now time.Time) (sentinelbus.EnrolmentCode, error) {
	var (
		c       sentinelbus.EnrolmentCode
		profile string
	)
	err := s.db.QueryRow(ctx, `
		UPDATE enrolment_code SET used_at = $3, sentinel_id = $2
		WHERE hash = $1 AND used_at IS NULL AND expires_at > $3
		RETURNING id, site_id, name, profile, created_by, created_at, expires_at`,
		hash, sentinelID, now).
		Scan(&c.ID, &c.SiteID, &c.Name, &profile, &c.CreatedBy, &c.CreatedAt, &c.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, sentinelbus.ErrCode
	}
	if err != nil {
		return c, err
	}

	c.Profile, err = sentinelbus.ParseProfile(profile)
	c.Hash, c.UsedAt, c.SentinelID = hash, now, sentinelID
	return c, err
}

func (s *Store) InsertSentinel(ctx context.Context, sn sentinelbus.Sentinel) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO sentinel (id, site_id, name, profile, enrolled_at, version, os, arch, hostname, settings_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		sn.ID, sn.SiteID, sn.Name, sn.Profile.String(), sn.EnrolledAt, sn.Version, sn.OS, sn.Arch, sn.Hostname,
		sn.SettingsVersion)

	if code, constraint := pgCode(err); code == "23505" && constraint == "sentinel_name" {
		return sentinelbus.ErrNameTaken
	}
	return err
}

func (s *Store) InsertKey(ctx context.Context, k sentinelbus.Key) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO sentinel_key (id, sentinel_id, sign_key, seal_key, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		k.ID, k.SentinelID, []byte(k.SignKey), k.SealKey, k.CreatedAt)
	return err
}

const sentinelColumns = `id, site_id, name, profile, enrolled_at, retired_at, version, os, arch, hostname,
	last_seq, last_seen_at, clock_offset_ms, settings_version, uninstall_requested_at, update_check_requested_at, health, capabilities, reported_stance,
	CASE WHEN failing_at = last_seen_at THEN failing END`

func scanSentinel(row pgx.Row) (sentinelbus.Sentinel, error) {
	var (
		sn              sentinelbus.Sentinel
		profile         string
		retired, seenAt *time.Time
		uninstall       *time.Time
		updateCheck     *time.Time
		caps, stance    []byte
		failing         []byte
	)
	err := row.Scan(&sn.ID, &sn.SiteID, &sn.Name, &profile, &sn.EnrolledAt, &retired, &sn.Version, &sn.OS,
		&sn.Arch, &sn.Hostname, &sn.LastSeq, &seenAt, &sn.ClockOffsetMS, &sn.SettingsVersion, &uninstall, &updateCheck, &sn.Health, &caps, &stance, &failing)
	if err != nil {
		return sn, notFound(err)
	}
	if caps != nil {
		if err := json.Unmarshal(caps, &sn.Capabilities); err != nil {
			return sn, fmt.Errorf("reading a sentinel's capabilities: %w", err)
		}
	}
	if stance != nil {
		sn.ReportedStance = &wire.CurrentStance{}
		if err := json.Unmarshal(stance, sn.ReportedStance); err != nil {
			return sn, fmt.Errorf("reading a sentinel's stance: %w", err)
		}
	}
	if failing != nil {
		if err := json.Unmarshal(failing, &sn.Failing); err != nil {
			return sn, fmt.Errorf("reading what a sentinel said is failing: %w", err)
		}
	}

	sn.Profile, err = sentinelbus.ParseProfile(profile)
	sn.EnrolledAt, sn.RetiredAt, sn.LastSeenAt = sn.EnrolledAt.UTC(), orZeroTime(retired), orZeroTime(seenAt)
	sn.UninstallRequestedAt, sn.UpdateCheckRequestedAt = orZeroTime(uninstall), orZeroTime(updateCheck)
	return sn, err
}

func (s *Store) SentinelByID(ctx context.Context, id uuid.UUID) (sentinelbus.Sentinel, error) {
	return scanSentinel(s.db.QueryRow(ctx, "SELECT "+sentinelColumns+" FROM sentinel WHERE id = $1", id))
}

// SetSettingsVersion records the settings a sentinel has acknowledged.
func (s *Store) SetSettingsVersion(ctx context.Context, id uuid.UUID, version string) error {
	_, err := s.db.Exec(ctx, "UPDATE sentinel SET settings_version = $2 WHERE id = $1", id, version)
	return err
}

func (s *Store) LockSentinel(ctx context.Context, id uuid.UUID) (sentinelbus.Sentinel, error) {
	return scanSentinel(s.db.QueryRow(ctx, "SELECT "+sentinelColumns+" FROM sentinel WHERE id = $1 FOR UPDATE", id))
}

func (s *Store) LiveKey(ctx context.Context, sentinelID uuid.UUID) (sentinelbus.Key, error) {
	var (
		k    sentinelbus.Key
		sign []byte
	)
	err := s.db.QueryRow(ctx, `
		SELECT id, sentinel_id, sign_key, seal_key, created_at
		FROM sentinel_key WHERE sentinel_id = $1 AND revoked_at IS NULL`, sentinelID).
		Scan(&k.ID, &k.SentinelID, &sign, &k.SealKey, &k.CreatedAt)
	k.SignKey = sign
	return k, notFound(err)
}

// LatestKey is the sentinel's newest key, revoked or not: what a retired
// sentinel still signs with.
func (s *Store) LatestKey(ctx context.Context, sentinelID uuid.UUID) (sentinelbus.Key, error) {
	var (
		k    sentinelbus.Key
		sign []byte
	)
	err := s.db.QueryRow(ctx, `
		SELECT id, sentinel_id, sign_key, seal_key, created_at
		FROM sentinel_key WHERE sentinel_id = $1 ORDER BY created_at DESC LIMIT 1`, sentinelID).
		Scan(&k.ID, &k.SentinelID, &sign, &k.SealKey, &k.CreatedAt)
	k.SignKey = sign
	return k, notFound(err)
}

func (s *Store) Sentinels(ctx context.Context, siteID uuid.UUID) ([]sentinelbus.Sentinel, error) {
	rows, err := s.db.Query(ctx,
		"SELECT "+sentinelColumns+" FROM sentinel WHERE site_id = $1 AND retired_at IS NULL ORDER BY name", siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []sentinelbus.Sentinel
	for rows.Next() {
		sn, err := scanSentinel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

func (s *Store) Retire(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, "UPDATE sentinel SET retired_at = $2 WHERE id = $1 AND retired_at IS NULL", id, now)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}

	_, err = s.db.Exec(ctx, "UPDATE sentinel_key SET revoked_at = $2 WHERE sentinel_id = $1 AND revoked_at IS NULL", id, now)
	return err == nil, err
}

func (s *Store) RequestUninstall(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE sentinel SET uninstall_requested_at = $2
		WHERE id = $1 AND retired_at IS NULL AND uninstall_requested_at IS NULL`, id, now)
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) Watched(ctx context.Context) ([]sentinelbus.Sentinel, error) {
	rows, err := s.db.Query(ctx,
		"SELECT "+sentinelColumns+" FROM sentinel WHERE retired_at IS NULL AND last_seen_at IS NOT NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []sentinelbus.Sentinel
	for rows.Next() {
		sn, err := scanSentinel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// InsertEvent keeps an event belfry raised. Its sequence number is 0: the
// sentinel's own numbers are its outbox's, and this came from no outbox.
func (s *Store) InsertEvent(ctx context.Context, sn sentinelbus.Sentinel, at time.Time, typ string, body []byte) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO event (sentinel_id, site_id, at, seq, iface, target, type, body, episode)
		VALUES ($1, $2, $3, 0, '', '', $4, $5, $6)`,
		sn.ID, sn.SiteID, at, typ, jsonb(body), sentinelbus.Episode(typ, "", "", body))
	return err
}

func (s *Store) SetHealth(ctx context.Context, id uuid.UUID, health string) error {
	_, err := s.db.Exec(ctx, "UPDATE sentinel SET health = $2 WHERE id = $1", id, health)
	return err
}

func (s *Store) SetUpdateCheck(ctx context.Context, id uuid.UUID, at time.Time) error {
	var v any
	if !at.IsZero() {
		v = at
	}
	_, err := s.db.Exec(ctx, "UPDATE sentinel SET update_check_requested_at = $2 WHERE id = $1 AND retired_at IS NULL", id, v)
	return err
}

func (s *Store) Seen(ctx context.Context, sn sentinelbus.Sentinel) error {
	var caps any
	if sn.Capabilities != nil {
		b, err := json.Marshal(sn.Capabilities)
		if err != nil {
			return err
		}
		caps = string(b)
	}
	var stance any
	if sn.ReportedStance != nil {
		b, err := json.Marshal(sn.ReportedStance)
		if err != nil {
			return err
		}
		stance = string(b)
	}
	var failing any
	if sn.Failing != nil {
		b, err := json.Marshal(sn.Failing)
		if err != nil {
			return err
		}
		failing = string(b)
	}
	_, err := s.db.Exec(ctx, `
		UPDATE sentinel SET last_seq = $2, last_seen_at = $3, version = $4, clock_offset_ms = $5, capabilities = $6,
			reported_stance = $7, failing = $8, failing_at = $3
		WHERE id = $1`,
		sn.ID, sn.LastSeq, sn.LastSeenAt, sn.Version, sn.ClockOffsetMS, caps, stance, failing)
	return err
}

// jsonb is a jsonb column's value: NULL for no JSON.
func jsonb(v []byte) any {
	if len(v) == 0 {
		return nil
	}
	return string(v)
}

// InsertItem runs inside a savepoint, so an item Postgres refuses (a JSON
// number beyond its numeric range, a month with no partition) is rolled back
// alone and the batch's transaction goes on. It must be called inside a
// transaction, which Ingest always is.
func (s *Store) InsertItem(ctx context.Context, sn sentinelbus.Sentinel, kind wire.Kind, it wire.Item) error {
	if _, err := s.db.Exec(ctx, "SAVEPOINT item"); err != nil {
		return err
	}

	err := s.insertItem(ctx, sn, kind, it)
	if err == nil {
		_, err = s.db.Exec(ctx, "RELEASE SAVEPOINT item")
		return err
	}
	if errors.Is(err, sentinelbus.ErrItemRefused) {
		if _, rbErr := s.db.Exec(ctx, "ROLLBACK TO SAVEPOINT item"); rbErr != nil {
			return rbErr
		}
		return err
	}

	code, _ := pgCode(err)
	if code == "" {
		// Not Postgres refusing the values: the connection, or a bug.
		return err
	}
	if _, rbErr := s.db.Exec(ctx, "ROLLBACK TO SAVEPOINT item"); rbErr != nil {
		return rbErr
	}

	switch {
	case code == "23514":
		// No partition of the table holds the row's time.
		return sentinelbus.ErrNoPartition
	case strings.HasPrefix(code, "22"), strings.HasPrefix(code, "23"):
		// Data exceptions and integrity violations: these values, not
		// the database.
		return fmt.Errorf("%w: %w", sentinelbus.ErrItemRefused, err)
	}
	return err
}

func (s *Store) insertItem(ctx context.Context, sn sentinelbus.Sentinel, kind wire.Kind, it wire.Item) error {
	var err error

	switch kind {
	case wire.KindObservation:
		_, err = s.db.Exec(ctx, `
			INSERT INTO observation (sentinel_id, site_id, at, seq, iface, target, metric, stance, n, min, max, mean, last)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			sn.ID, sn.SiteID, it.At, it.Seq, it.Iface, it.Target, it.Metric, it.Stance, it.N, it.Min, it.Max, it.Mean, it.Last)
	case wire.KindEvent:
		_, err = s.db.Exec(ctx, `
			INSERT INTO event (sentinel_id, site_id, at, seq, iface, target, type, body, episode)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			sn.ID, sn.SiteID, it.At, it.Seq, it.Iface, it.Target, it.Type, jsonb(it.Body),
			sentinelbus.Episode(it.Type, it.Iface, it.Target, it.Body))
	case wire.KindTest:
		// Kept only when it names a run of this sentinel's; one that
		// doesn't is refused, as a value the database won't take.
		var tag pgconn.CommandTag
		tag, err = s.db.Exec(ctx, `
			INSERT INTO test_sample (sentinel_id, site_id, run_id, at, seq, iface, type, body)
			SELECT $1, $2, id, $4, $5, $6, $7, $8 FROM test_run WHERE id = $3 AND sentinel_id = $1`,
			sn.ID, sn.SiteID, it.Run, it.At, it.Seq, it.Iface, it.Type, jsonb(it.Body))
		if err == nil && tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: the test run %q isn't this sentinel's", sentinelbus.ErrItemRefused, it.Run)
		}
	case wire.KindLog:
		_, err = s.db.Exec(ctx, `
			INSERT INTO log_line (sentinel_id, site_id, at, seq, source, line)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			sn.ID, sn.SiteID, it.At, it.Seq, it.Source, it.Line)
	case wire.KindLink:
		_, err = s.db.Exec(ctx, `
			INSERT INTO link (sentinel_id, site_id, at, seq, iface, state)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			sn.ID, sn.SiteID, it.At, it.Seq, it.Iface, jsonb(it.State))
	case wire.KindScan:
		_, err = s.db.Exec(ctx, `
			INSERT INTO scan (sentinel_id, site_id, at, seq, iface, aps)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			sn.ID, sn.SiteID, it.At, it.Seq, it.Iface, jsonb(it.APs))
	case wire.KindPort:
		_, err = s.db.Exec(ctx, `
			INSERT INTO port_heard (sentinel_id, site_id, at, seq, iface, heard)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			sn.ID, sn.SiteID, it.At, it.Seq, it.Iface, jsonb(it.State))
	default:
		return errors.New("no table for item kind " + kind.String())
	}

	return err
}

func (s *Store) EnsureMonth(ctx context.Context, t time.Time) error {
	for _, table := range sentinelbus.Tables {
		if err := pgdb.EnsureMonth(ctx, s.db, table, t); err != nil {
			return err
		}
	}
	return nil
}

// Report reads in six queries, each bounded by since so it touches only the
// partitions that can hold the answer.
func (s *Store) Report(ctx context.Context, sentinelID uuid.UUID, since time.Time, limit int) (sentinelbus.Report, error) {
	var r sentinelbus.Report

	links, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (iface) iface, at, state FROM link
		WHERE sentinel_id = $1 AND at > $2
		ORDER BY iface, at DESC, seq DESC`, sentinelID, since)
	if err != nil {
		return r, err
	}
	r.Links, err = pgx.CollectRows(links, func(row pgx.CollectableRow) (sentinelbus.Link, error) {
		var (
			l     sentinelbus.Link
			state []byte
		)
		err := row.Scan(&l.Iface, &l.At, &state)
		l.At, l.State = l.At.UTC(), state
		return l, err
	})
	if err != nil {
		return r, err
	}

	ports, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (iface) iface, at, heard FROM port_heard
		WHERE sentinel_id = $1 AND at > $2
		ORDER BY iface, at DESC, seq DESC`, sentinelID, since)
	if err != nil {
		return r, err
	}
	r.Ports, err = pgx.CollectRows(ports, func(row pgx.CollectableRow) (sentinelbus.Port, error) {
		var (
			p     sentinelbus.Port
			heard []byte
		)
		err := row.Scan(&p.Iface, &p.At, &heard)
		p.At, p.Heard = p.At.UTC(), heard
		return p, err
	})
	if err != nil {
		return r, err
	}

	var aps []byte
	err = s.db.QueryRow(ctx, `
		SELECT iface, at, aps FROM scan WHERE sentinel_id = $1 AND at > $2
		ORDER BY at DESC, seq DESC LIMIT 1`, sentinelID, since).Scan(&r.Scan.Iface, &r.Scan.At, &aps)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return r, err
	default:
		r.Scan.At, r.Scan.APs = r.Scan.At.UTC(), aps
	}

	metrics, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (iface, metric, target) at, iface, target, metric, stance, n, min, max, mean, last FROM observation
		WHERE sentinel_id = $1 AND at > $2
		ORDER BY iface, metric, target, at DESC, seq DESC`, sentinelID, since)
	if err != nil {
		return r, err
	}
	r.Metrics, err = pgx.CollectRows(metrics, func(row pgx.CollectableRow) (sentinelbus.Metric, error) {
		var m sentinelbus.Metric
		err := row.Scan(&m.At, &m.Iface, &m.Target, &m.Metric, &m.Stance, &m.N, &m.Min, &m.Max, &m.Mean, &m.Last)
		m.At = m.At.UTC()
		return m, err
	})
	if err != nil {
		return r, err
	}

	events, err := s.db.Query(ctx, `
		SELECT at, iface, target, type, body FROM event WHERE sentinel_id = $1 AND at > $2
		ORDER BY at DESC, seq DESC LIMIT $3`, sentinelID, since, limit)
	if err != nil {
		return r, err
	}
	r.Events, err = pgx.CollectRows(events, func(row pgx.CollectableRow) (sentinelbus.Event, error) {
		var (
			e    sentinelbus.Event
			body []byte
		)
		err := row.Scan(&e.At, &e.Iface, &e.Target, &e.Type, &body)
		e.At, e.Body = e.At.UTC(), body
		return e, err
	})
	if err != nil {
		return r, err
	}

	logs, err := s.db.Query(ctx, `
		SELECT at, source, line FROM log_line WHERE sentinel_id = $1 AND at > $2
		ORDER BY at DESC, seq DESC LIMIT $3`, sentinelID, since, limit)
	if err != nil {
		return r, err
	}
	r.Logs, err = pgx.CollectRows(logs, func(row pgx.CollectableRow) (sentinelbus.LogLine, error) {
		var l sentinelbus.LogLine
		err := row.Scan(&l.At, &l.Source, &l.Line)
		l.At = l.At.UTC()
		return l, err
	})
	return r, err
}

// ScansSince is each radio's newest scan stamped at or after since.
func (s *Store) ScansSince(ctx context.Context, sentinelID uuid.UUID, since time.Time) ([]sentinelbus.Scan, error) {
	rows, err := s.db.Query(ctx, `
		SELECT DISTINCT ON (iface) iface, at, aps FROM scan WHERE sentinel_id = $1 AND at >= $2
		ORDER BY iface, at DESC, seq DESC`, sentinelID, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.Scan, error) {
		var (
			sc  sentinelbus.Scan
			aps []byte
		)
		err := row.Scan(&sc.Iface, &sc.At, &aps)
		sc.At, sc.APs = sc.At.UTC(), aps
		return sc, err
	})
}
