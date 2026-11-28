// Package pg is belfry's Postgres: its migrations, and (as they arrive) its
// stores (docs/02-architecture.md, "Storage in Postgres").
//
// The migrations are numbered SQL files in migrations/, embedded in the
// binary, applied at start in one transaction under an advisory lock by
// foundation/pgdb. They only add. The rules, and why the rollback depends on
// them, are in CLAUDE.md, "When there is a database".
package pg

import (
	"embed"

	"github.com/jroedel/belfry/foundation/pgdb"
)

//go:embed migrations/*.sql
var files embed.FS

// lockKey is belfry's advisory lock for migrations: "belfry" in ASCII. Any
// other application sharing the database picks its own.
const lockKey = 0x62656c667279

// Migrator is belfry's migrations, ready to apply, dry-run or verify.
func Migrator() (pgdb.Migrator, error) {
	ms, err := pgdb.Load(files, "migrations")
	if err != nil {
		return pgdb.Migrator{}, err
	}

	return pgdb.Migrator{Migrations: ms, LockKey: lockKey}, nil
}
