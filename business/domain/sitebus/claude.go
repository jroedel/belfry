package sitebus

import (
	"context"
	"fmt"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Whether Claude may act at a site directly (docs/08, "Investigating
// directly"): start and stop its own connect stances, and ask for checks
// and scans now. On by default. Turning it off leaves Claude reading, and
// proposing once proposals exist; a stance Claude already started runs
// on to its end, and Claude may still stop it.

// SiteClaudeMaySwitch reads the setting for the bus that enforces it; it
// checks no access.
func (b *Business) SiteClaudeMaySwitch(ctx context.Context, siteID uuid.UUID) (bool, error) {
	on, err := b.storer.ClaudeMaySwitch(ctx, siteID)
	if err != nil {
		return false, fmt.Errorf("reading whether Claude may switch: %w", err)
	}
	return on, nil
}

// ClaudeMaySwitch reads the setting for a person who may see the site.
func (b *Business) ClaudeMaySwitch(ctx context.Context, a Access, siteID uuid.UUID) (bool, error) {
	if !a.CanView(siteID) {
		return false, ErrNotFound
	}
	return b.SiteClaudeMaySwitch(ctx, siteID)
}

// SetClaudeMaySwitch turns the setting on or off. Only the site's admins
// and owners may, and never through a key: a key is Claude's, and Claude
// doesn't widen its own limits. The change is audited as site.update.
func (b *Business) SetClaudeMaySwitch(ctx context.Context, actor userbus.Person, a Access, siteID uuid.UUID, on bool) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	}
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		before, err := store.ClaudeMaySwitch(ctx, siteID)
		if err != nil || before == on {
			return err
		}
		if err := store.SetClaudeMaySwitch(ctx, siteID, on); err != nil {
			return err
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: actor.Actor(), Verb: auditbus.SiteUpdate, SiteID: siteID, ObjectType: "site", ObjectID: siteID.String(),
			Before: auditbus.JSON(map[string]bool{"claude_may_switch": before}),
			After:  auditbus.JSON(map[string]bool{"claude_may_switch": on}),
		})
	})
	if err != nil {
		return fmt.Errorf("setting whether Claude may switch: %w", err)
	}
	return nil
}
