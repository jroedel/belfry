package pgdb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BreakingMarker, as the first line of a migration file, marks it breaking:
// a binary that does not know it must not run on a database it has been
// applied to.
const BreakingMarker = "-- migrate: breaking"

// Migration is one numbered SQL file.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Breaking bool
}

// Status is what a database holds compared with what this binary knows.
type Status struct {
	// Applied is how many migrations the database records.
	Applied int

	// Pending are the migrations this binary knows and the database lacks,
	// in order.
	Pending []Migration

	// Newer are versions the database records that this binary does not
	// know: a newer binary applied them. Fine unless one is breaking.
	Newer []int
}

// ErrNewerBreaking means the database holds a breaking migration this binary
// does not know, so this binary is too old to run on it.
var ErrNewerBreaking = errors.New("the database has a breaking migration this binary does not know; it is too old for this database")

// ErrPending means the database lacks migrations this binary needs.
var ErrPending = errors.New("the database lacks migrations this binary needs")

var fileName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Load reads every NNNN_name.sql file in dir of fsys, in order. Versions start
// at 1 and have no gaps, so a file added out of turn, or a renumbered one, is
// a build-time test failure rather than a production surprise.
func Load(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("reading migrations: %w", err)
	}

	var ms []Migration
	for _, e := range entries {
		m := fileName.FindStringSubmatch(e.Name())
		if e.IsDir() || m == nil {
			return nil, fmt.Errorf("migrations: %s is not named NNNN_name.sql", e.Name())
		}

		body, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("reading migration %s: %w", e.Name(), err)
		}

		version, _ := strconv.Atoi(m[1])
		first, _, _ := strings.Cut(string(body), "\n")

		ms = append(ms, Migration{
			Version:  version,
			Name:     m[2],
			SQL:      string(body),
			Breaking: strings.TrimSpace(first) == BreakingMarker,
		})
	}

	slices.SortFunc(ms, func(a, b Migration) int { return a.Version - b.Version })

	for i, m := range ms {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migrations: expected version %04d, found %04d_%s", i+1, m.Version, m.Name)
		}
	}

	return ms, nil
}

// Migrator applies migrations under a Postgres advisory lock, so two
// processes starting at once (a deploy and the cron watchdog) cannot race.
type Migrator struct {
	Migrations []Migration

	// LockKey names the advisory lock. One per application sharing a
	// database.
	LockKey int64
}

const createTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    integer     PRIMARY KEY,
	name       text        NOT NULL,
	breaking   boolean     NOT NULL,
	applied_at timestamptz NOT NULL DEFAULT now()
)`

// Migrate applies every pending migration, in one transaction, and returns
// the status from before it did.
func (mg Migrator) Migrate(ctx context.Context, pool *pgxpool.Pool) (Status, error) {
	return mg.run(ctx, pool, true)
}

// DryRun applies every pending migration in a transaction and rolls it back:
// -check's proof that the migrations would apply, made against the live
// database while the old binary is still serving.
func (mg Migrator) DryRun(ctx context.Context, pool *pgxpool.Pool) (Status, error) {
	return mg.run(ctx, pool, false)
}

func (mg Migrator) run(ctx context.Context, pool *pgxpool.Pool, commit bool) (Status, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return Status{}, fmt.Errorf("migrations: %w", err)
	}
	// A no-op after Commit; on every other path it ends the transaction.
	defer tx.Rollback(ctx)

	// The transaction-level lock is released by the commit or the rollback,
	// so no return path can leave it held.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", mg.LockKey); err != nil {
		return Status{}, fmt.Errorf("migrations: taking the lock: %w", err)
	}

	if _, err := tx.Exec(ctx, createTable); err != nil {
		return Status{}, fmt.Errorf("migrations: %w", err)
	}

	status, err := mg.status(ctx, tx)
	if err != nil {
		return status, err
	}

	for _, m := range status.Pending {
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			return status, fmt.Errorf("migration %04d_%s: %w", m.Version, m.Name, err)
		}

		if _, err := tx.Exec(ctx,
			"INSERT INTO schema_migrations (version, name, breaking) VALUES ($1, $2, $3)",
			m.Version, m.Name, m.Breaking); err != nil {
			return status, fmt.Errorf("recording migration %04d_%s: %w", m.Version, m.Name, err)
		}
	}

	if commit {
		if err := tx.Commit(ctx); err != nil {
			return status, fmt.Errorf("migrations: %w", err)
		}
	}

	return status, nil
}

// Verify is /healthz's schema check: every migration this binary needs is
// applied, and no breaking one it does not know is. It reads; it never
// migrates.
func (mg Migrator) Verify(ctx context.Context, q Querier) error {
	status, err := mg.status(ctx, q)
	switch {
	case err != nil:
		return err
	case len(status.Pending) > 0:
		return fmt.Errorf("%w: %d to apply", ErrPending, len(status.Pending))
	default:
		return nil
	}
}

// Querier is what status needs: a pool or a transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (mg Migrator) status(ctx context.Context, q Querier) (Status, error) {
	rows, err := q.Query(ctx, "SELECT version, breaking FROM schema_migrations ORDER BY version")
	if err != nil {
		return Status{}, fmt.Errorf("reading schema_migrations: %w", err)
	}

	type applied struct {
		version  int
		breaking bool
	}
	got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (applied, error) {
		var a applied
		err := r.Scan(&a.version, &a.breaking)
		return a, err
	})
	if err != nil {
		return Status{}, fmt.Errorf("reading schema_migrations: %w", err)
	}

	status := Status{Applied: len(got)}
	known := len(mg.Migrations)

	have := make(map[int]bool, len(got))
	for _, a := range got {
		have[a.version] = true
		if a.version > known {
			status.Newer = append(status.Newer, a.version)
			if a.breaking {
				return status, fmt.Errorf("%w (version %04d)", ErrNewerBreaking, a.version)
			}
		}
	}

	for _, m := range mg.Migrations {
		if !have[m.Version] {
			status.Pending = append(status.Pending, m)
		}
	}

	return status, nil
}
