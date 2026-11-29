package sentineldb

import (
	"context"
	"strconv"
	"strings"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
)

// where builds a query's conditions, numbering its parameters.
type where struct {
	conds []string
	args  []any
}

// add appends cond, whose one "?" stands for v.
func (w *where) add(cond string, v any) {
	w.args = append(w.args, v)
	w.conds = append(w.conds, strings.Replace(cond, "?", "$"+strconv.Itoa(len(w.args)), 1))
}

func (w *where) sql() string { return strings.Join(w.conds, " AND ") }

// period is every history query's start: the site, the period, and the
// sentinel when one is named. site_id leads, as the partitions' indexes do.
func period(siteID uuid.UUID, q sentinelbus.History) *where {
	w := &where{}
	w.add("site_id = ?", siteID)
	w.add("at >= ?", q.Since)
	w.add("at < ?", q.Until)
	if q.SentinelID != (uuid.UUID{}) {
		w.add("sentinel_id = ?", q.SentinelID)
	}
	return w
}

func (w *where) limit(n int) string {
	w.args = append(w.args, n)
	return " ORDER BY at DESC, seq DESC LIMIT $" + strconv.Itoa(len(w.args))
}

func (s *Store) LinkHistory(ctx context.Context, siteID uuid.UUID, q sentinelbus.History) ([]sentinelbus.Link, error) {
	w := period(siteID, q)
	if q.Iface != "" {
		w.add("iface = ?", q.Iface)
	}

	rows, err := s.db.Query(ctx, "SELECT sentinel_id, iface, at, state FROM link WHERE "+w.sql()+w.limit(q.Limit), w.args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.Link, error) {
		var (
			l     sentinelbus.Link
			state []byte
		)
		err := row.Scan(&l.SentinelID, &l.Iface, &l.At, &state)
		l.At, l.State = l.At.UTC(), state
		return l, err
	})
}

func (s *Store) Observations(ctx context.Context, siteID uuid.UUID, q sentinelbus.History) ([]sentinelbus.Metric, error) {
	w := period(siteID, q)
	if q.Iface != "" {
		w.add("iface = ?", q.Iface)
	}
	if q.Target != "" {
		w.add("target = ?", q.Target)
	}
	if q.Metric != "" {
		w.add("metric = ?", q.Metric)
	}

	rows, err := s.db.Query(ctx, `
		SELECT sentinel_id, at, iface, target, metric, stance, n, min, max, mean, last
		FROM observation WHERE `+w.sql()+w.limit(q.Limit), w.args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.Metric, error) {
		var m sentinelbus.Metric
		err := row.Scan(&m.SentinelID, &m.At, &m.Iface, &m.Target, &m.Metric, &m.Stance, &m.N, &m.Min, &m.Max, &m.Mean, &m.Last)
		m.At = m.At.UTC()
		return m, err
	})
}

func (s *Store) EventHistory(ctx context.Context, siteID uuid.UUID, q sentinelbus.History) ([]sentinelbus.Event, error) {
	w := period(siteID, q)
	if q.Iface != "" {
		w.add("iface = ?", q.Iface)
	}
	if q.Target != "" {
		w.add("target = ?", q.Target)
	}
	switch {
	case strings.HasSuffix(q.Type, ".") && len(q.Type) > 1:
		// A family, such as "probe.": the types that start with it.
		// starts_with rather than LIKE, so nothing needs escaping.
		w.add("starts_with(type, ?)", q.Type)
	case q.Type != "":
		w.add("type = ?", q.Type)
	}

	rows, err := s.db.Query(ctx, "SELECT sentinel_id, at, iface, target, type, body, episode FROM event WHERE "+w.sql()+w.limit(q.Limit), w.args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.Event, error) {
		var (
			e    sentinelbus.Event
			body []byte
		)
		err := row.Scan(&e.SentinelID, &e.At, &e.Iface, &e.Target, &e.Type, &body, &e.Episode)
		e.At, e.Body = e.At.UTC(), body
		return e, err
	})
}

func (s *Store) LogHistory(ctx context.Context, siteID uuid.UUID, q sentinelbus.History) ([]sentinelbus.LogLine, error) {
	w := period(siteID, q)
	if q.Source != "" {
		w.add("source = ?", q.Source)
	}
	if q.Contains != "" {
		// strpos rather than LIKE, so the text needs no escaping.
		w.add("strpos(lower(line), lower(?)) > 0", q.Contains)
	}

	rows, err := s.db.Query(ctx, "SELECT sentinel_id, at, source, line FROM log_line WHERE "+w.sql()+w.limit(q.Limit), w.args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sentinelbus.LogLine, error) {
		var l sentinelbus.LogLine
		err := row.Scan(&l.SentinelID, &l.At, &l.Source, &l.Line)
		l.At = l.At.UTC()
		return l, err
	})
}
