package sentineldb

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

const testRunColumns = `id, site_id, sentinel_id, stance_id, kind, params, started_at, finished_at, summary, tag_sent`

func scanTestRun(row pgx.Row) (sentinelbus.TestRun, error) {
	var (
		r        sentinelbus.TestRun
		kind     string
		params   []byte
		finished *time.Time
		summary  []byte
	)
	err := row.Scan(&r.ID, &r.SiteID, &r.SentinelID, &r.StanceID, &kind, &params, &r.StartedAt, &finished, &summary, &r.TagSent)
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

func (s *Store) InsertPlaceTag(ctx context.Context, t sentinelbus.PlaceTag) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO place_tag (id, run_id, place, at, by_kind, by_id, by_label)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		t.ID, t.RunID, t.Place, t.At, t.By.Kind.String(), t.By.ID, t.By.Label)
	return err
}

// UndoPlaceTag is one statement, so two taps on Undo undo it once.
func (s *Store) UndoPlaceTag(ctx context.Context, runID, tagID uuid.UUID, at, since time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE place_tag SET undone_at = $3
		WHERE id = $2 AND run_id = $1 AND undone_at IS NULL AND at > $4`, runID, tagID, at, since)
	return tag.RowsAffected() == 1, err
}

func (s *Store) PlaceTags(ctx context.Context, runID uuid.UUID) ([]sentinelbus.PlaceTag, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, run_id, place, at, by_kind, by_id, by_label, undone_at
		FROM place_tag WHERE run_id = $1 ORDER BY at, id`, runID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.PlaceTag, error) {
		var (
			t      sentinelbus.PlaceTag
			kind   string
			undone *time.Time
		)
		if err := row.Scan(&t.ID, &t.RunID, &t.Place, &t.At, &kind, &t.By.ID, &t.By.Label, &undone); err != nil {
			return t, err
		}
		t.By.Kind, t.At = auditbus.MustParseActorKind(kind), t.At.UTC()
		if undone != nil {
			t.UndoneAt = undone.UTC()
		}
		return t, nil
	})
}

func (s *Store) SetTagSent(ctx context.Context, sentinelID, runID uuid.UUID, command string) error {
	_, err := s.db.Exec(ctx, "UPDATE test_run SET tag_sent = $3 WHERE id = $1 AND sentinel_id = $2", runID, sentinelID, command)
	return err
}
