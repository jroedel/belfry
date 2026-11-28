// Package auditdb keeps auditbus's two logs in Postgres (migration
// 0002_audit).
package auditdb

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is auditbus.Storer on Postgres.
type Store struct {
	db pgdb.DB
}

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store {
	return &Store{db: db}
}

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) auditbus.Storer {
	return &Store{db: tx}
}

// nullable is a uuid column's value: NULL for the zero UUID.
func nullable(id uuid.UUID) any {
	if id == (uuid.UUID{}) {
		return nil
	}
	return id
}

// jsonb is a jsonb column's value: NULL for no JSON.
func jsonb(v jsontext.Value) any {
	if len(v) == 0 {
		return nil
	}
	return string(v)
}

func (s *Store) Insert(ctx context.Context, e auditbus.Entry) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO audit_entry (id, at, actor_kind, actor_id, actor_on_behalf_of, actor_label,
			verb, site_id, object_type, object_id, before, after, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		e.ID, e.At, e.Actor.Kind.String(), e.Actor.ID, e.Actor.OnBehalfOf, e.Actor.Label,
		e.Verb.String(), nullable(e.SiteID), e.ObjectType, e.ObjectID,
		jsonb(e.Before), jsonb(e.After), e.Reason)

	return err
}

// where builds a WHERE clause from conditions, numbering the placeholders.
type where struct {
	conds []string
	args  []any
}

func (w *where) add(cond string, arg any) {
	w.args = append(w.args, arg)
	w.conds = append(w.conds, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(w.args))))
}

func (w *where) String() string {
	if len(w.conds) == 0 {
		return ""
	}
	return "WHERE " + strings.Join(w.conds, " AND ")
}

func (s *Store) List(ctx context.Context, f auditbus.Filter) ([]auditbus.Entry, error) {
	var w where
	if f.SiteID != (uuid.UUID{}) {
		w.add("site_id = ?", f.SiteID)
	}
	if f.Sites != nil {
		w.add("site_id = ANY(?)", f.Sites)
	}
	if f.Person != "" {
		// Both placeholders become the same argument.
		w.add("(actor_id = ? OR actor_on_behalf_of = ?)", f.Person)
	}
	if !f.Verb.IsZero() {
		w.add("verb = ?", f.Verb.String())
	}
	if f.ObjectID != "" {
		w.add("object_id = ?", f.ObjectID)
	}
	if !f.Before.IsZero() {
		w.add("at < ?", f.Before)
	}
	w.args = append(w.args, f.Limit)

	rows, err := s.db.Query(ctx, `
		SELECT id, at, actor_kind, actor_id, actor_on_behalf_of, actor_label,
			verb, site_id, object_type, object_id, before, after, reason
		FROM audit_entry `+w.String()+fmt.Sprintf(`
		ORDER BY at DESC, id DESC
		LIMIT $%d`, len(w.args)), w.args...)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (auditbus.Entry, error) {
		var (
			e             auditbus.Entry
			kind, verb    string
			site          *uuid.UUID
			before, after []byte
		)
		err := r.Scan(&e.ID, &e.At, &kind, &e.Actor.ID, &e.Actor.OnBehalfOf, &e.Actor.Label,
			&verb, &site, &e.ObjectType, &e.ObjectID, &before, &after, &e.Reason)
		if err != nil {
			return e, err
		}

		// A kind or verb this binary doesn't know was written by a newer
		// one; it is shown as it was written rather than refused.
		e.Actor.Kind, _ = auditbus.ParseActorKind(kind)
		e.Verb, _ = auditbus.ParseVerb(verb)
		if site != nil {
			e.SiteID = *site
		}
		e.Before, e.After = before, after
		e.At = e.At.UTC()

		return e, nil
	})
}

func (s *Store) InsertSecurity(ctx context.Context, e auditbus.SecurityEvent) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO security_log (id, at, kind, person_id, address, source, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		e.ID, e.At, e.Kind.String(), e.PersonID, e.Address, e.Source, e.Detail)

	return err
}

func (s *Store) ListSecurity(ctx context.Context, f auditbus.SecurityFilter) ([]auditbus.SecurityEvent, error) {
	var w where
	if f.PersonID != "" {
		w.add("person_id = ?", f.PersonID)
	}
	if f.Address != "" {
		w.add("lower(address) = lower(?)", f.Address)
	}
	if !f.Before.IsZero() {
		w.add("at < ?", f.Before)
	}
	w.args = append(w.args, f.Limit)

	rows, err := s.db.Query(ctx, `
		SELECT id, at, kind, person_id, address, source, detail
		FROM security_log `+w.String()+fmt.Sprintf(`
		ORDER BY at DESC, id DESC
		LIMIT $%d`, len(w.args)), w.args...)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (auditbus.SecurityEvent, error) {
		var (
			e    auditbus.SecurityEvent
			kind string
			at   time.Time
		)
		err := r.Scan(&e.ID, &at, &kind, &e.PersonID, &e.Address, &e.Source, &e.Detail)
		e.Kind, _ = auditbus.ParseSecurityKind(kind)
		e.At = at.UTC()
		return e, err
	})
}
