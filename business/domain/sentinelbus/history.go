package sentinelbus

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/sitebus"
)

// Bounds on a history query (docs/08: results are bounded, and say what
// they left out).
const (
	defaultRows = 100
	maxRows     = 500
	maxPeriod   = 35 * 24 * time.Hour // what the partitions keep (docs/06)
)

// History is a period of what a site's sentinels reported, for the console
// and Claude. Since and Until bound it (Until exclusive); the rest narrow
// it. SentinelID may be zero for events, which can span a site.
type History struct {
	SentinelID   uuid.UUID
	Since, Until time.Time

	Iface    string // links, observations, events
	Target   string // observations, events
	Metric   string // observations
	Type     string // events: a type, or a family ending in "." such as "probe."
	Source   string // log lines
	Contains string // log lines: text the line contains, any case

	Limit int
}

// HistoryRows are a query's rows, newest first, and whether there were more
// than Limit; the next page ends where these do (Until = the last row's At).
type HistoryRows[T any] struct {
	Rows []T
	More bool
}

// HistoryStorer is the store's half of History.
type HistoryStorer interface {
	LinkHistory(ctx context.Context, siteID uuid.UUID, q History) ([]Link, error)
	Observations(ctx context.Context, siteID uuid.UUID, q History) ([]Metric, error)
	EventHistory(ctx context.Context, siteID uuid.UUID, q History) ([]Event, error)
	LogHistory(ctx context.Context, siteID uuid.UUID, q History) ([]LogLine, error)
}

// check bounds q for a person with access a at a site, and asks the store
// for one row more than the limit, to tell whether there are more.
func (b *Business) check(ctx context.Context, a sitebus.Access, siteID uuid.UUID, q *History, needSentinel bool, now time.Time) error {
	if !a.CanView(siteID) {
		return sitebus.ErrNotFound
	}

	if q.SentinelID != (uuid.UUID{}) {
		s, err := b.storer.SentinelByID(ctx, q.SentinelID)
		switch {
		case errors.Is(err, ErrNotFound) || (err == nil && s.SiteID != siteID):
			return sitebus.ErrNotFound
		case err != nil:
			return fmt.Errorf("reading a sentinel: %w", err)
		}
	} else if needSentinel {
		return fmt.Errorf("%w: name the sentinel", ErrInvalid)
	}

	if q.Until.IsZero() {
		q.Until = now
	}
	if q.Since.IsZero() {
		q.Since = q.Until.Add(-24 * time.Hour)
	}
	switch {
	case !q.Since.Before(q.Until):
		return fmt.Errorf("%w: the period's start must be before its end", ErrInvalid)
	case q.Until.Sub(q.Since) > maxPeriod:
		return fmt.Errorf("%w: a period is at most 35 days, which is as long as belfry keeps minute-by-minute reports", ErrInvalid)
	}

	if q.Limit <= 0 {
		q.Limit = defaultRows
	}
	q.Limit = min(q.Limit, maxRows) + 1
	return nil
}

func page[T any](rows []T, limit int, err error) (HistoryRows[T], error) {
	if err != nil {
		return HistoryRows[T]{}, err
	}
	if len(rows) >= limit {
		return HistoryRows[T]{Rows: rows[:limit-1], More: true}, nil
	}
	return HistoryRows[T]{Rows: rows}, nil
}

// LinkHistory is a sentinel's link changes over a period (docs/08,
// link_history).
func (b *Business) LinkHistory(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, q History) (HistoryRows[Link], error) {
	if err := b.check(ctx, a, siteID, &q, true, now); err != nil {
		return HistoryRows[Link]{}, err
	}
	rows, err := b.storer.LinkHistory(ctx, siteID, q)
	return page(rows, q.Limit, err)
}

// Observations is a sentinel's minute summaries over a period.
func (b *Business) Observations(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, q History) (HistoryRows[Metric], error) {
	if err := b.check(ctx, a, siteID, &q, true, now); err != nil {
		return HistoryRows[Metric]{}, err
	}
	rows, err := b.storer.Observations(ctx, siteID, q)
	return page(rows, q.Limit, err)
}

// Events is a site's or one sentinel's events over a period.
func (b *Business) Events(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, q History) (HistoryRows[Event], error) {
	if err := b.check(ctx, a, siteID, &q, false, now); err != nil {
		return HistoryRows[Event]{}, err
	}
	rows, err := b.storer.EventHistory(ctx, siteID, q)
	return page(rows, q.Limit, err)
}

// LogLines is a sentinel's kept log lines over a period.
func (b *Business) LogLines(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, q History) (HistoryRows[LogLine], error) {
	if err := b.check(ctx, a, siteID, &q, true, now); err != nil {
		return HistoryRows[LogLine]{}, err
	}
	rows, err := b.storer.LogHistory(ctx, siteID, q)
	return page(rows, q.Limit, err)
}
