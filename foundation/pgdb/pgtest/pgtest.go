// Package pgtest gives a test its own empty Postgres schema.
//
// Tests reach a real Postgres, because what they check is SQL that only
// Postgres runs: partitions, advisory locks, ON CONFLICT. A fake would test
// the fake. Each test gets a schema of its own, named at random, set as the
// connection's search_path and dropped when the test ends, so tests run in
// parallel against one database without seeing each other's rows.
//
// The database is TEST_DATABASE_URL (make db-up starts one in Docker, and
// the Makefile points the variable at it). When it is unset or does not
// answer, the test is skipped with a sentence saying so, unless
// REQUIRE_TEST_DATABASE=1, which CI sets: there, a database that is missing
// is a failure, never a skip (docs/15-ci-cd.md, principle 9).
package pgtest

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// URL is the test database's URL with search_path set to a fresh schema,
// which is created now and dropped when the test ends. Use it where the code
// under test opens its own pool.
func URL(t testing.TB) string {
	t.Helper()

	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		unavailable(t, "TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		unavailable(t, fmt.Sprintf("the test database does not answer (%v)", err))
	}
	defer admin.Close(ctx)

	schema := "t_" + strings.ToLower(rand.Text()[:16])
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("creating the test schema: %v", err)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		conn, err := pgx.Connect(ctx, base)
		if err != nil {
			t.Errorf("dropping the test schema: %v", err)
			return
		}
		defer conn.Close(ctx)

		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("dropping the test schema: %v", err)
		}
	})

	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}

	return base + sep + "search_path=" + schema
}

// Pool is a pool on a fresh schema (see URL), closed when the test ends.
func Pool(t testing.TB) *pgxpool.Pool {
	t.Helper()

	pool, err := pgxpool.New(context.Background(), URL(t))
	if err != nil {
		t.Fatalf("opening the test pool: %v", err)
	}
	t.Cleanup(pool.Close)

	return pool
}

func unavailable(t testing.TB, why string) {
	t.Helper()

	if os.Getenv("REQUIRE_TEST_DATABASE") == "1" {
		t.Fatalf("%s, and REQUIRE_TEST_DATABASE=1", why)
	}

	t.Skipf("%s; run make db-up for the tests that need Postgres", why)
}
