package pgdb

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// EnsureMonth makes table's partition for the calendar month (UTC) that
// holds t, if it isn't there yet. The partition is named table_YYYY_MM and
// covers [first of the month, first of the next).
//
// table must be partitioned by range on one timestamptz column. Indexes
// declared on table are made on the partition by Postgres itself.
//
// Making a partition takes a brief lock on table, so this is run ahead of
// time from a timer, not per insert.
func EnsureMonth(ctx context.Context, db DB, table string, t time.Time) error {
	t = t.UTC()
	from := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 1, 0)

	part := pgx.Identifier{fmt.Sprintf("%s_%04d_%02d", table, from.Year(), from.Month())}.Sanitize()
	parent := pgx.Identifier{table}.Sanitize()

	// Literals rather than parameters: DDL takes no parameters, and both
	// are formatted here from a time.Time, never from input.
	_, err := db.Exec(ctx, fmt.Sprintf(
		"CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s')",
		part, parent, from.Format(time.RFC3339), to.Format(time.RFC3339)))
	if err != nil {
		return fmt.Errorf("making the %s partition for %s: %w", table, from.Format("2006-01"), err)
	}

	return nil
}
