package sentineldb

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

const testRunColumns = `id, site_id, sentinel_id, stance_id, kind, params, started_at, finished_at, summary`

func scanTestRun(row pgx.Row) (sentinelbus.TestRun, error) {
	var (
		r        sentinelbus.TestRun
		kind     string
		params   []byte
		finished *time.Time
		summary  []byte
	)
	err := row.Scan(&r.ID, &r.SiteID, &r.SentinelID, &r.StanceID, &kind, &params, &r.StartedAt, &finished, &summary)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, sentinelbus.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	r.Kind = wire.MustParseStance(kind)
	r.Params, r.Summary, r.StartedAt = jsontext.Value(params), jsontext.Value(summary), r.StartedAt.UTC()
	if finished != nil {
		r.FinishedAt = finished.UTC()
	}
	return r, nil
}

func (s *Store) InsertTestRun(ctx context.Context, r sentinelbus.TestRun) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO test_run (id, site_id, sentinel_id, stance_id, kind, params, started_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		r.ID, r.SiteID, r.SentinelID, r.StanceID, r.Kind.String(), jsonb(r.Params), r.StartedAt)
	return err
}

func (s *Store) TestRunByID(ctx context.Context, id uuid.UUID) (sentinelbus.TestRun, error) {
	return scanTestRun(s.db.QueryRow(ctx, "SELECT "+testRunColumns+" FROM test_run WHERE id = $1", id))
}

// TestRuns is the site's runs, or one sentinel's when sentinelID isn't
// zero, newest first.
func (s *Store) TestRuns(ctx context.Context, siteID, sentinelID uuid.UUID, limit int) ([]sentinelbus.TestRun, error) {
	rows, err := s.db.Query(ctx, "SELECT "+testRunColumns+` FROM test_run
		WHERE site_id = $1 AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR sentinel_id = $2)
		ORDER BY started_at DESC LIMIT $3`, siteID, sentinelID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (sentinelbus.TestRun, error) { return scanTestRun(r) })
}

// TestSamples is a run's samples stamped from since on: the run's start,
// so only the partitions it can be in are read.
func (s *Store) TestSamples(ctx context.Context, runID uuid.UUID, since time.Time, limit int) ([]sentinelbus.TestSample, error) {
	rows, err := s.db.Query(ctx, `
		SELECT run_id, at, iface, type, body FROM test_sample
		WHERE run_id = $1 AND at >= $2 ORDER BY at, seq LIMIT $3`, runID, since, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.TestSample, error) {
		var (
			t    sentinelbus.TestSample
			body []byte
		)
		err := row.Scan(&t.RunID, &t.At, &t.Iface, &t.Type, &body)
		t.At, t.Body = t.At.UTC(), jsontext.Value(body)
		return t, err
	})
}

func (s *Store) FinishTestRun(ctx context.Context, sentinelID, runID uuid.UUID, at time.Time, summary jsontext.Value) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE test_run SET finished_at = $3, summary = $4
		WHERE id = $1 AND sentinel_id = $2 AND finished_at IS NULL`, runID, sentinelID, at, jsonb(summary))
	return tag.RowsAffected() == 1, err
}
