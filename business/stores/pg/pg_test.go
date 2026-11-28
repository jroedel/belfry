package pg_test

import (
	"testing"

	"github.com/jroedel/belfry/business/stores/pg"
	"github.com/jroedel/belfry/foundation/pgdb/pgtest"
)

// Every embedded migration loads, applies to an empty database, and leaves
// it verified: the check that a migration added to this repository works on
// a fresh install. (A migration's effect on a database that predates it is
// tested by the store that owns it.)
func TestMigrationsApplyToAnEmptyDatabase(t *testing.T) {
	mg, err := pg.Migrator()
	if err != nil {
		t.Fatal(err)
	}

	pool := pgtest.Pool(t)
	if _, err := mg.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	if err := mg.Verify(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
}
