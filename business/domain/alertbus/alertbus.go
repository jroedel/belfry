// Package alertbus is alerts (docs/07): the rules that turn events into
// alerts, an alert's life from open to acknowledged to cleared, and each
// site's rules.
//
// Evaluate runs every minute. It works from the state of things rather
// than from a stream of events, because an event can arrive late, with an
// old time, from a sentinel's outbox after an outage, and a cursor over
// event times would pass it by. Each minute it reads what the rules need
// (each sentinel's health, the latest event of each probe episode, the
// day's rollbacks, the last half hour's failed joins), opens what should be
// open and clears what should be cleared. At most one alert is open per
// rule, sentinel and episode, so opening one is a single statement.
package alertbus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Errors a caller can tell apart.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid")
)

// Alert is one alert.
type Alert struct {
	ID           uuid.UUID
	SiteID       uuid.UUID
	SentinelID   uuid.UUID
	SentinelName string
	Rule         Rule
	Episode      string
	Urgent       bool

	// Summary says what happened in a line, without the sentinel's name,
	// which goes before it: "a-hall: the gateway failing on wlan0". Its
	// targets, interfaces and versions came from a sentinel, so it is
	// observed text (docs/12).
	Summary string

	OpenedAt    time.Time
	LastEventAt time.Time

	AcknowledgedAt time.Time
	AcknowledgedBy uuid.UUID
	// AcknowledgedByLabel is who acknowledged it, as their email or name.
	AcknowledgedByLabel string

	ClearedAt time.Time

	// The mail's bookkeeping (notify.go).
	Reminders         int
	NotifiedAt        time.Time
	ClearedNotifiedAt time.Time
}

// State is where the alert is.
func (a Alert) State() State {
	switch {
	case !a.ClearedAt.IsZero():
		return StateCleared
	case !a.AcknowledgedAt.IsZero():
		return StateAcknowledged
	}
	return StateOpen
}

// key names the episode an alert is about, of one rule and sentinel.
func key(r Rule, sentinel uuid.UUID, episode string) string {
	return r.String() + "|" + sentinel.String() + "|" + episode
}

// SentinelState is what the offline rule reads of a sentinel in use.
type SentinelState struct {
	ID, SiteID uuid.UUID
	Name       string
	Health     string
	LastSeenAt time.Time
}

// Event is an event as the rules read it.
type Event struct {
	SentinelID, SiteID uuid.UUID
	SentinelName       string
	Type               string
	Iface, Target      string
	Episode            string
	Body               []byte
	At                 time.Time
}

// Storer keeps alerts and the rules, and reads what the rules need.
type Storer interface {
	WithTx(tx pgdb.DB) Storer

	// Sentinels is every sentinel in use that has reported.
	Sentinels(ctx context.Context) ([]SentinelState, error)
	// LatestInEpisodes is the latest event of each episode whose key
	// starts with prefix, since since.
	LatestInEpisodes(ctx context.Context, prefix string, since time.Time) ([]Event, error)
	// EventsOfType is every event of these types since since.
	EventsOfType(ctx context.Context, types []string, since time.Time) ([]Event, error)

	// SiteRules is each site's rules that aren't the defaults; Rules one
	// site's, nil for the defaults.
	SiteRules(ctx context.Context) (map[uuid.UUID]Rules, error)
	Rules(ctx context.Context, siteID uuid.UUID) (*Rules, error)
	SetRules(ctx context.Context, siteID uuid.UUID, r *Rules) error

	// OpenAlert keeps a, unless one for its rule, sentinel and episode is
	// open already, and reports whether it did.
	OpenAlert(ctx context.Context, a Alert) (bool, error)
	// Ever reports whether an alert for this rule, sentinel and episode
	// was ever opened.
	Ever(ctx context.Context, r Rule, sentinel uuid.UUID, episode string) (bool, error)
	// Open is every alert not cleared.
	Open(ctx context.Context) ([]Alert, error)
	Touch(ctx context.Context, id uuid.UUID, lastEventAt time.Time) error
	Clear(ctx context.Context, id uuid.UUID, at time.Time) error
	// Acknowledge records who acknowledged an open alert, and reports false
	// when it was acknowledged or cleared already.
	Acknowledge(ctx context.Context, id, by uuid.UUID, at time.Time) (bool, error)
	Alert(ctx context.Context, id uuid.UUID) (Alert, error)
	// SiteAlerts is a site's alerts opened since since, or still open,
	// newest first.
	SiteAlerts(ctx context.Context, siteID uuid.UUID, since time.Time, limit int) ([]Alert, error)
	// OpenCounts is how many alerts each site has open.
	OpenCounts(ctx context.Context) (map[uuid.UUID]int, error)
}

// InTx runs fn in one transaction.
type InTx func(ctx context.Context, fn func(tx pgdb.DB) error) error

// Business is alerts.
type Business struct {
	log    *slog.Logger
	storer Storer
	audit  *auditbus.Business
	inTx   InTx
}

// New is a Business.
func New(log *slog.Logger, storer Storer, audit *auditbus.Business, inTx InTx) *Business {
	return &Business{log: log, storer: storer, audit: audit, inTx: inTx}
}

// recentFor is how far back the console's list of a site's alerts goes.
const recentFor = 30 * 24 * time.Hour

// Alerts is a site's open alerts and those of the last 30 days, newest
// first, for a person who may see it.
func (b *Business) Alerts(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, limit int) ([]Alert, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out, err := b.storer.SiteAlerts(ctx, siteID, now.Add(-recentFor), limit)
	if err != nil {
		return nil, fmt.Errorf("listing a site's alerts: %w", err)
	}
	return out, nil
}

// OpenCounts is how many alerts each of the person's sites has open.
func (b *Business) OpenCounts(ctx context.Context, a sitebus.Access) (map[uuid.UUID]int, error) {
	all, err := b.storer.OpenCounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("counting open alerts: %w", err)
	}
	for site := range all {
		if !a.CanView(site) {
			delete(all, site)
		}
	}
	return all, nil
}

// Acknowledge records that actor has seen the alert: it stops reminders,
// and stays open until its episode ends. An alert whose rule clears on
// acknowledgement (an update rolled back) clears. Only the site's admins
// and owners may; acknowledging twice is not an error.
func (b *Business) Acknowledge(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID, alertID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}
	return b.acknowledge(ctx, now, actor, siteID, alertID)
}

func (b *Business) acknowledge(ctx context.Context, now time.Time, actor userbus.Person, siteID, alertID uuid.UUID) error {
	al, err := b.storer.Alert(ctx, alertID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && al.SiteID != siteID):
		return sitebus.ErrNotFound
	case err != nil:
		return fmt.Errorf("reading an alert: %w", err)
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		ok, err := store.Acknowledge(ctx, alertID, actor.ID, now)
		if err != nil || !ok {
			return err
		}
		if clearsOnAcknowledge(al.Rule) {
			if err := store.Clear(ctx, alertID, now); err != nil {
				return err
			}
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      auditbus.Actor{Kind: auditbus.ActorPerson, ID: actor.ID.String(), Label: actor.Label()},
			Verb:       auditbus.AlertAcknowledge,
			SiteID:     siteID,
			ObjectType: "alert",
			ObjectID:   alertID.String(),
			Before:     auditbus.JSON(map[string]string{"rule": al.Rule.String(), "summary": al.Summary}),
		})
	})
	if err != nil {
		return fmt.Errorf("acknowledging an alert: %w", err)
	}
	return nil
}

func clearsOnAcknowledge(r Rule) bool { return r == RuleUpdateRolledBack }
