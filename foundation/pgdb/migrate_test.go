package pgdb_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/pgdb/pgtest"
)

func files(names map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, body := range names {
		fsys["m/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	return fsys
}

func load(t *testing.T, names map[string]string) []pgdb.Migration {
	t.Helper()

	ms, err := pgdb.Load(files(names), "m")
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

var v1 = map[string]string{
	"0001_people.sql": "CREATE TABLE people (id bigint PRIMARY KEY);",
}

var v2 = map[string]string{
	"0001_people.sql": "CREATE TABLE people (id bigint PRIMARY KEY);",
	"0002_email.sql":  "ALTER TABLE people ADD COLUMN email text;",
}

func TestLoadRefusesGapsAndBadNames(t *testing.T) {
	for name, fsys := range map[string]map[string]string{
		"a gap":         {"0001_a.sql": "", "0003_c.sql": ""},
		"not from 0001": {"0002_b.sql": ""},
		"a bad name":    {"0001_A-b.sql": ""},
	} {
		if _, err := pgdb.Load(files(fsys), "m"); err == nil {
			t.Errorf("%s: Load accepted it", name)
		}
	}
}

func TestLoadReadsTheBreakingMarker(t *testing.T) {
	ms := load(t, map[string]string{
		"0001_a.sql": "CREATE TABLE a (x int);",
		"0002_b.sql": pgdb.BreakingMarker + "\nALTER TABLE a DROP COLUMN x;",
	})

	if ms[0].Breaking || !ms[1].Breaking {
		t.Errorf("breaking = %v, %v; want false, true", ms[0].Breaking, ms[1].Breaking)
	}
}

func migrator(ms []pgdb.Migration) pgdb.Migrator {
	return pgdb.Migrator{Migrations: ms, LockKey: 4242}
}

func TestMigrateAppliesOnceAndVerifies(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := t.Context()
	mg := migrator(load(t, v2))

	if err := mg.Verify(ctx, pool); err == nil {
		// schema_migrations does not exist yet, which is an error too.
		t.Fatal("Verify passed before any migration")
	}

	st, err := mg.Migrate(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Pending) != 2 {
		t.Errorf("first run: %d pending, want 2", len(st.Pending))
	}

	st, err = mg.Migrate(ctx, pool)
	if err != nil || len(st.Pending) != 0 || st.Applied != 2 {
		t.Fatalf("second run: %+v, %v; want nothing pending, 2 applied", st, err)
	}

	if err := mg.Verify(ctx, pool); err != nil {
		t.Errorf("Verify after migrating: %v", err)
	}

	if _, err := pool.Exec(ctx, "INSERT INTO people (id, email) VALUES (1, 'a@example.org')"); err != nil {
		t.Errorf("the migrated table is not usable: %v", err)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := t.Context()
	mg := migrator(load(t, v2))

	st, err := mg.DryRun(ctx, pool)
	if err != nil || len(st.Pending) != 2 {
		t.Fatalf("DryRun = %+v, %v; want 2 pending", st, err)
	}

	if exists(t, pool, "people") {
		t.Error("DryRun left the people table behind")
	}
}

func TestDryRunReportsAMigrationThatWouldFail(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := t.Context()

	bad := migrator(load(t, map[string]string{
		"0001_people.sql": "CREATE TABLE people (id bigint PRIMARY KEY);",
		"0002_broken.sql": "ALTER TABLE nobody ADD COLUMN x int;",
	}))

	if _, err := bad.DryRun(ctx, pool); err == nil || !strings.Contains(err.Error(), "0002_broken") {
		t.Fatalf("DryRun = %v; want the failing migration named", err)
	}
}

// The rollback case docs/02 depends on: a newer binary migrated, the deploy
// put the older one back, and the older one keeps running.
func TestAnOlderBinaryRunsOnANewerSchema(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := t.Context()

	if _, err := migrator(load(t, v2)).Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	older := migrator(load(t, v1))
	if err := older.Verify(ctx, pool); err != nil {
		t.Errorf("an older binary is refused by an additive migration: %v", err)
	}
	if _, err := older.DryRun(ctx, pool); err != nil {
		t.Errorf("an older binary's -check fails on an additive migration: %v", err)
	}
}

func TestAnOlderBinaryIsRefusedAfterABreakingMigration(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := t.Context()

	newer := migrator(load(t, map[string]string{
		"0001_people.sql": "CREATE TABLE people (id bigint PRIMARY KEY, email text);",
		"0002_drop.sql":   pgdb.BreakingMarker + "\nALTER TABLE people DROP COLUMN email;",
	}))
	if _, err := newer.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	older := migrator(load(t, map[string]string{
		"0001_people.sql": "CREATE TABLE people (id bigint PRIMARY KEY, email text);",
	}))

	if err := older.Verify(ctx, pool); !errors.Is(err, pgdb.ErrNewerBreaking) {
		t.Errorf("Verify = %v; want ErrNewerBreaking", err)
	}
	if _, err := older.DryRun(ctx, pool); !errors.Is(err, pgdb.ErrNewerBreaking) {
		t.Errorf("DryRun = %v; want ErrNewerBreaking", err)
	}
}

func TestVerifyReportsPending(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := t.Context()

	if _, err := migrator(load(t, v1)).Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	if err := migrator(load(t, v2)).Verify(ctx, pool); !errors.Is(err, pgdb.ErrPending) {
		t.Errorf("Verify = %v; want ErrPending", err)
	}
}

func TestRedactHidesThePassword(t *testing.T) {
	got := pgdb.Redact("postgres://belfry:s3cret@db.example.org:5432/belfry")
	if strings.Contains(got, "s3cret") {
		t.Errorf("Redact = %q", got)
	}
}

func exists(t *testing.T, pool *pgxpool.Pool, table string) bool {
	t.Helper()

	var ok bool
	err := pool.QueryRow(t.Context(),
		"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1)",
		table).Scan(&ok)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestDescribeNamesNoAccount(t *testing.T) {
	err := &pgconn.PgError{Code: "28P01", Message: `password authentication failed for user "acct_belfry"`}

	got := pgdb.Describe(fmt.Errorf("connecting: %w", err))
	if strings.Contains(got, "acct_belfry") || !strings.Contains(got, "28P01") {
		t.Errorf("Describe = %q", got)
	}
}

func TestOpenNamesNoAccountWhenNothingListens(t *testing.T) {
	_, err := pgdb.Open(t.Context(), "postgres://acct_belfry:s3cret@127.0.0.1:1/acct_db?sslmode=disable&connect_timeout=2", 2)
	if !errors.Is(err, pgdb.ErrUnreachable) {
		t.Fatalf("Open = %v; want ErrUnreachable", err)
	}
	for _, secret := range []string{"acct_belfry", "s3cret", "acct_db", "127.0.0.1"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("Open's error %q names %q", err, secret)
		}
	}
}
