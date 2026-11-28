// Package dbtest gives a store's tests a database with every belfry
// migration applied. A package of its own, so that the testing package never
// reaches the production binary.
package dbtest

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/business/stores/pg"
	"github.com/jroedel/belfry/foundation/pgdb/pgtest"
)

// Pool is a pool on a fresh schema with every belfry migration applied,
// for the stores' tests.
func Pool(t testing.TB) *pgxpool.Pool {
	t.Helper()

	mg, err := pg.Migrator()
	if err != nil {
		t.Fatal(err)
	}

	pool := pgtest.Pool(t)
	if _, err := mg.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}

	return pool
}
