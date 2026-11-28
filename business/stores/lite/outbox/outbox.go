// Package outbox is the sentinel's queue of what it has yet to send belfry
// (docs/05, "Working offline"), in SQLite.
//
// Every item gets the next sequence number when it is added. belfry stores
// the highest it has taken and ignores repeats, so the sentinel can resend
// anything it isn't sure arrived; an item leaves the outbox only when belfry
// says it has it.
//
// The rules for this database are the siblings' (CLAUDE.md, "When there is a
// database"): idempotent CREATE ... STRICT DDL run at every start, a later
// column as an AddColumn beside it, and nothing in the CREATE that mentions
// a later column.
package outbox

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/sqldb"
)

// AUTOINCREMENT, not a plain INTEGER PRIMARY KEY: without it SQLite reuses
// the highest sequence number once that row is deleted, and docs/05 wants
// numbers that increase forever. at is Unix milliseconds, UTC.
const schema = `
CREATE TABLE IF NOT EXISTS outbox (
    seq   INTEGER PRIMARY KEY AUTOINCREMENT,
    kind  TEXT    NOT NULL,
    at    INTEGER NOT NULL,
    size  INTEGER NOT NULL,
    item  BLOB    NOT NULL
) STRICT;
`

// Expected is the schema this binary needs, for a health check.
var Expected = sqldb.Expected{"outbox": {"seq", "kind", "at", "size", "item"}}

// Outbox is the queue.
type Outbox struct {
	db *sql.DB
}

// Open opens the outbox at path, making it if need be, readable only by its
// owner.
func Open(ctx context.Context, path string) (*Outbox, error) {
	db, err := sqldb.Open(path)
	if err != nil {
		return nil, err
	}

	if err := sqldb.Init(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("making the outbox: %w", err)
	}
	if err := sqldb.Restrict(path); err != nil {
		db.Close()
		return nil, err
	}

	return &Outbox{db: db}, nil
}

// Close closes the database.
func (o *Outbox) Close() error { return o.db.Close() }

// Add queues item and returns its sequence number. item.Seq is ignored.
func (o *Outbox) Add(ctx context.Context, item wire.Item) (int64, error) {
	item.Seq = 0
	body, err := json.Marshal(item)
	if err != nil {
		return 0, fmt.Errorf("queueing an item: %w", err)
	}

	var seq int64
	err = o.db.QueryRowContext(ctx,
		"INSERT INTO outbox (kind, at, size, item) VALUES (?, ?, ?, ?) RETURNING seq",
		item.Kind, item.At.UnixMilli(), len(body), body).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("queueing an item: %w", err)
	}
	return seq, nil
}

// Pending is the oldest items not yet acknowledged: at most limit of them,
// and at most about maxBytes of JSON.
func (o *Outbox) Pending(ctx context.Context, limit, maxBytes int) ([]wire.Item, error) {
	rows, err := o.db.QueryContext(ctx, "SELECT seq, size, item FROM outbox ORDER BY seq LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("reading the outbox: %w", err)
	}
	defer rows.Close()

	var (
		items []wire.Item
		total int
	)
	for rows.Next() {
		var (
			seq  int64
			size int
			body []byte
		)
		if err := rows.Scan(&seq, &size, &body); err != nil {
			return nil, fmt.Errorf("reading the outbox: %w", err)
		}
		if total += size; total > maxBytes && len(items) > 0 {
			break
		}

		var item wire.Item
		if err := json.Unmarshal(body, &item); err != nil {
			return nil, fmt.Errorf("reading outbox item %d: %w", seq, err)
		}
		item.Seq = seq
		items = append(items, item)
	}
	return items, rows.Err()
}

// Ack drops everything up to stored, which belfry says it has. If belfry has
// more than this outbox ever numbered (the database was lost, and belfry
// remembers), numbering continues after belfry's, or belfry would ignore
// every new item as a repeat.
func (o *Outbox) Ack(ctx context.Context, stored int64) error {
	tx, err := o.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, "DELETE FROM outbox WHERE seq <= ?", stored); err != nil {
		return fmt.Errorf("acknowledging: %w", err)
	}

	// sqlite_sequence has the outbox's row once anything has been added.
	res, err := tx.ExecContext(ctx, "UPDATE sqlite_sequence SET seq = max(seq, ?) WHERE name = 'outbox'", stored)
	if err != nil {
		return fmt.Errorf("acknowledging: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 && stored > 0 {
		if _, err := tx.ExecContext(ctx, "INSERT INTO sqlite_sequence (name, seq) VALUES ('outbox', ?)", stored); err != nil {
			return fmt.Errorf("acknowledging: %w", err)
		}
	}

	return tx.Commit()
}

// Prune keeps the outbox within docs/05's bounds while belfry is out of
// reach: nothing older than maxAge, and no more than maxBytes, dropping the
// oldest observations before any event or log line. It returns how many
// items it dropped.
func (o *Outbox) Prune(ctx context.Context, now time.Time, maxAge time.Duration, maxBytes int64) (int64, error) {
	res, err := o.db.ExecContext(ctx, "DELETE FROM outbox WHERE at < ?", now.Add(-maxAge).UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("pruning the outbox: %w", err)
	}
	dropped, _ := res.RowsAffected()

	var total int64
	if err := o.db.QueryRowContext(ctx, "SELECT coalesce(sum(size), 0) FROM outbox").Scan(&total); err != nil {
		return dropped, fmt.Errorf("pruning the outbox: %w", err)
	}
	if total <= maxBytes {
		return dropped, nil
	}

	// Observations first, oldest first, until the excess is gone: a row
	// goes if what was dropped before it doesn't yet cover the excess. A
	// running sum, so it is one statement rather than a loop of deletes.
	res, err = o.db.ExecContext(ctx, `
		DELETE FROM outbox WHERE seq IN (
			SELECT seq FROM (
				SELECT seq, size,
					sum(size) OVER (ORDER BY kind != 'observation', seq ROWS UNBOUNDED PRECEDING) AS running
				FROM outbox
			) WHERE running - size < ?
		)`, total-maxBytes)
	if err != nil {
		return dropped, fmt.Errorf("pruning the outbox: %w", err)
	}

	n, _ := res.RowsAffected()
	return dropped + n, nil
}

// Len reports how many items wait, and their bytes.
func (o *Outbox) Len(ctx context.Context) (int, int64, error) {
	var (
		n     int
		bytes int64
	)
	err := o.db.QueryRowContext(ctx, "SELECT count(*), coalesce(sum(size), 0) FROM outbox").Scan(&n, &bytes)
	return n, bytes, err
}
