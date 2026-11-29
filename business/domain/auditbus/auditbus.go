// Package auditbus is belfry's two logs (docs/03, "The audit log"):
//
//   - the audit log: who changed what, before and after, and why. It is
//     written in the same transaction as the change it records, so the two
//     commit together or not at all. Append-only: nothing edits or deletes
//     an entry, and it is kept for two years.
//   - the security log: sign-ins, sign-outs and failures, kept apart from
//     the audit log for one year.
//
// A bus that makes a change builds this one on its own transaction
// (NewWithTx) and records the entry before it commits.
package auditbus

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/foundation/pgdb"
)

// Actor is who made a change.
type Actor struct {
	Kind ActorKind

	// ID is the person's, the sentinel's, or empty for belfry itself.
	ID string

	// OnBehalfOf is the person Claude acted for. Set only for ActorClaude.
	OnBehalfOf string

	// Label is how the actor read at the time (an email address, a
	// sentinel's name), so an entry stays readable after the person or the
	// sentinel is gone.
	Label string
}

// Entry is one change.
type Entry struct {
	ID    uuid.UUID
	At    time.Time
	Actor Actor
	Verb  Verb

	// SiteID is the site the change belongs to; the zero UUID for one that
	// belongs to no site (bootstrapping the first owner).
	SiteID uuid.UUID

	ObjectType string
	ObjectID   string

	// Before and After are the object as JSON, where something changed.
	Before jsontext.Value
	After  jsontext.Value

	// Reason is why: an admin's note, Claude's reason, a proposal's
	// reasoning.
	Reason string
}

// Filter narrows a listing. Zero fields don't narrow.
type Filter struct {
	SiteID uuid.UUID

	// Sites limits the listing to these sites, for a person who is not an
	// owner. Nil means every site.
	Sites []uuid.UUID

	// Person matches the actor, or the person Claude acted for.
	Person   string
	Verb     Verb
	ObjectID string

	// Before lists only entries older than this, for paging.
	Before time.Time

	// Limit caps the listing; 0 means DefaultLimit, and it never exceeds
	// MaxLimit.
	Limit int
}

// Listing limits.
const (
	DefaultLimit = 50
	MaxLimit     = 500
)

// ErrInvalid means an entry is missing something every entry needs.
var ErrInvalid = errors.New("the audit entry is incomplete")

// Storer is where entries are kept. auditdb is the Postgres one.
type Storer interface {
	WithTx(tx pgdb.DB) Storer
	Insert(ctx context.Context, e Entry) error
	List(ctx context.Context, f Filter) ([]Entry, error)
	InsertSecurity(ctx context.Context, e SecurityEvent) error
	ListSecurity(ctx context.Context, f SecurityFilter) ([]SecurityEvent, error)
}

// Business records and lists both logs.
type Business struct {
	storer Storer
	now    func() time.Time
}

// New is a Business on storer.
func New(storer Storer) *Business {
	return &Business{storer: storer, now: time.Now}
}

// NewWithTx is this Business writing inside tx, so that an entry commits with
// the change it records.
func (b *Business) NewWithTx(tx pgdb.DB) *Business {
	return &Business{storer: b.storer.WithTx(tx), now: b.now}
}

// Record writes one entry. Its ID and time are set here.
func (b *Business) Record(ctx context.Context, e Entry) error {
	switch {
	case e.Verb.IsZero():
		return fmt.Errorf("%w: no verb", ErrInvalid)
	case e.Actor.Kind.IsZero():
		return fmt.Errorf("%w: no actor", ErrInvalid)
	case e.Actor.Kind != ActorBelfry && e.Actor.ID == "":
		return fmt.Errorf("%w: a %s actor needs an id", ErrInvalid, e.Actor.Kind)
	case e.Actor.Kind == ActorClaude && e.Actor.OnBehalfOf == "":
		return fmt.Errorf("%w: Claude acts only on behalf of a person", ErrInvalid)
	case e.Actor.Kind != ActorClaude && e.Actor.OnBehalfOf != "":
		return fmt.Errorf("%w: only Claude acts on behalf of someone", ErrInvalid)
	}

	// A caller that must name the entry before it is written (a stance
	// command carries its audit id) sets ID itself.
	if e.ID == (uuid.UUID{}) {
		e.ID = uuid.NewV7()
	}
	e.At = b.now().UTC()

	if err := b.storer.Insert(ctx, e); err != nil {
		return fmt.Errorf("recording %s: %w", e.Verb, err)
	}

	return nil
}

// List is the entries f selects, newest first.
func (b *Business) List(ctx context.Context, f Filter) ([]Entry, error) {
	f.Limit = clampLimit(f.Limit)

	entries, err := b.storer.List(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("listing the audit log: %w", err)
	}

	return entries, nil
}

// JSON is v as JSON for an entry's Before or After. A value that can't be
// marshalled is a programming error, so it panics rather than recording an
// entry that says less than the change did.
func JSON(v any) jsontext.Value {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("auditbus.JSON: %v", err))
	}
	return b
}

// SecurityEvent is one event at the door.
type SecurityEvent struct {
	ID   uuid.UUID
	At   time.Time
	Kind SecurityKind

	// PersonID is set when the address belongs to a person.
	PersonID string

	// Address is the email address that was tried, as typed.
	Address string

	// Source is the client's IP address.
	Source string

	// Detail is a short reason, such as "wrong code" or "code expired".
	Detail string
}

// SecurityFilter narrows a listing of the security log.
type SecurityFilter struct {
	PersonID string
	Address  string
	Before   time.Time
	Limit    int
}

// RecordSecurity writes one security event. Its ID and time are set here.
func (b *Business) RecordSecurity(ctx context.Context, e SecurityEvent) error {
	if e.Kind.IsZero() {
		return fmt.Errorf("%w: no kind", ErrInvalid)
	}

	e.ID = uuid.NewV7()
	e.At = b.now().UTC()

	if err := b.storer.InsertSecurity(ctx, e); err != nil {
		return fmt.Errorf("recording %s: %w", e.Kind, err)
	}

	return nil
}

// ListSecurity is the security events f selects, newest first.
func (b *Business) ListSecurity(ctx context.Context, f SecurityFilter) ([]SecurityEvent, error) {
	f.Limit = clampLimit(f.Limit)

	events, err := b.storer.ListSecurity(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("listing the security log: %w", err)
	}

	return events, nil
}

func clampLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultLimit
	default:
		return min(n, MaxLimit)
	}
}
