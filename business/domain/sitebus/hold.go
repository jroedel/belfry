package sitebus

import (
	"context"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/selfupdate"
)

// A site's hold on sentinel versions (docs/11, "Sentinels update
// themselves", step 3): the highest release its sentinels may install, or
// none. It reaches the sentinels in their settings, so changing it wakes
// them like a change of probe targets does.

// SiteHold reads a site's hold, for the settings belfry sends; it checks
// no access.
func (b *Business) SiteHold(ctx context.Context, siteID uuid.UUID) (string, error) {
	hold, err := b.storer.UpdateHold(ctx, siteID)
	if err != nil {
		return "", fmt.Errorf("reading a site's update hold: %w", err)
	}
	return hold, nil
}

// Hold reads a site's hold for a person who may see the site.
func (b *Business) Hold(ctx context.Context, a Access, siteID uuid.UUID) (string, error) {
	if !a.CanView(siteID) {
		return "", ErrNotFound
	}
	return b.SiteHold(ctx, siteID)
}

// SetHold holds a site's sentinels at version, or lets them install any
// release with "". Only the site's admins and owners may.
func (b *Business) SetHold(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID uuid.UUID, version string) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	case version != "" && !selfupdate.IsRelease(version):
		return fmt.Errorf("%w: a hold is a release version, like v0.3.1, or empty for none", ErrInvalid)
	}
	return b.setHold(ctx, siteID, version, auditbus.Actor{Kind: auditbus.ActorPerson, ID: actor.ID.String(), Label: actor.Label()}, "")
}

// HoldAfterRollback holds a site's sentinels at from when one of them
// rolled back the update to to, so the others don't install a version that
// just failed (docs/11, step 9). A hold already at or below from stays. A
// person lifts it once a fixed release is out.
func (b *Business) HoldAfterRollback(ctx context.Context, siteID uuid.UUID, sentinel, from, to string) error {
	if !selfupdate.IsRelease(from) {
		return nil
	}
	current, err := b.SiteHold(ctx, siteID)
	if err != nil {
		return err
	}
	if current != "" && !selfupdate.Newer(from, current) {
		return nil
	}
	return b.setHold(ctx, siteID, from, auditbus.Actor{Kind: auditbus.ActorBelfry, Label: "belfry"},
		fmt.Sprintf("%s rolled back the update to %s", sentinel, to))
}

func (b *Business) setHold(ctx context.Context, siteID uuid.UUID, version string, actor auditbus.Actor, why string) error {
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		before, err := store.UpdateHold(ctx, siteID)
		if err != nil {
			return err
		}
		if before == version {
			return nil
		}
		if err := store.SetUpdateHold(ctx, siteID, version); err != nil {
			return err
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      actor,
			Verb:       auditbus.SiteUpdate,
			SiteID:     siteID,
			ObjectType: "site",
			ObjectID:   siteID.String(),
			Before:     auditbus.JSON(map[string]string{"update_hold": before}),
			After:      auditbus.JSON(map[string]string{"update_hold": version}),
			Reason:     why,
		})
	})
	if err != nil {
		return fmt.Errorf("setting a site's update hold: %w", err)
	}
	for _, fn := range b.onProbes {
		fn(siteID)
	}
	return nil
}
