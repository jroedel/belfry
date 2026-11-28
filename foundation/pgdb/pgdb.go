// Package pgdb opens a Postgres pool and applies a set of numbered SQL
// migrations to it. It knows nothing of belfry's tables: the migrations are
// handed to it as files (business/stores/pg embeds belfry's).
//
// A hand-written runner rather than a migration library, as decided for
// docs/02's open question: it is short, it has one dependency (pgx, which
// belfry needs anyway), and the two rules belfry needs from it are its own:
//
//   - Migrations only add, so a binary must keep running on a schema a newer
//     binary migrated (the deploy rolls back by swapping the binary, not the
//     database). A migration this binary does not know is therefore fine,
//     unless it is marked breaking.
//   - A destructive change takes two releases, and its second migration is
//     marked breaking. A binary older than an applied breaking migration
//     refuses to start, -check refuses it, and /healthz reports it unhealthy.
package pgdb

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Open connects a pool to the database at dbURL with at most maxConns
// connections, and proves the database answers before returning.
//
// The pool is small on purpose: shared hosting limits connections per
// account (docs/02, "Storage in Postgres"), and belfry is one process.
func Open(ctx context.Context, dbURL string, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		// pgx's message can quote the URL, password included; this one
		// cannot.
		return nil, errors.New("the database URL could not be read; write it like postgres://user:password@host:5432/name")
	}

	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrUnreachable, Describe(err))
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("%w: %s", ErrUnreachable, Describe(err))
	}

	return pool, nil
}

// ErrUnreachable means the database did not answer, or refused the
// connection.
var ErrUnreachable = errors.New("the database does not answer")

var quoted = regexp.MustCompile(`"[^"]*"`)

// Describe says what went wrong with a database call without naming the
// host, the user or the database.
//
// Its sentences end up in public places: -check's output is printed by the
// deploy into a GitHub Actions log, and this repository is public. pgx's own
// messages name the host and the user ("failed to connect to user=… host=…"),
// and Postgres's quote the user ("password authentication failed for user
// "…""). So a server's error keeps its code and its message with every quoted
// name blanked, and anything else is reduced to what kind of failure it was.
func Describe(err error) string {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		return fmt.Sprintf("%s (SQLSTATE %s)", quoted.ReplaceAllString(pgErr.Message, `"…"`), pgErr.Code)
	}

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "it did not answer in time"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "nothing is listening at its address; is Postgres running?"
	default:
		return "the connection failed; check [db] url"
	}
}

// Redact is dbURL with its password removed, for messages and logs.
func Redact(dbURL string) string {
	u, err := url.Parse(dbURL)
	if err != nil {
		return "(an unreadable URL)"
	}

	return u.Redacted()
}
