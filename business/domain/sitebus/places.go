package sitebus

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// A site's places (docs/09, "Settings"): the names a person taps during a
// walkabout to say where the sentinel is now. They are plain names, kept
// in the order the admins added them, which is the order the walkabout
// page shows its buttons in. Taking one away leaves the walkabouts that
// used it as they were: a tag keeps its place's name.

// Bounds on places: enough buttons for a large building, few enough to
// find the one to tap on a phone.
const (
	MaxPlaces    = 60
	MaxPlaceName = 40
)

// Places is a site's places, in order, for a person who may see the site.
func (b *Business) Places(ctx context.Context, a Access, siteID uuid.UUID) ([]string, error) {
	if !a.CanView(siteID) {
		return nil, ErrNotFound
	}
	places, err := b.storer.Places(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("reading a site's places: %w", err)
	}
	return places, nil
}

// CleanPlace is name as a place is kept: trimmed, with its spaces run
// together, and an error a person can act on when it can't be one.
func CleanPlace(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	switch {
	case name == "":
		return "", fmt.Errorf("%w: name the place", ErrInvalid)
	case utf8.RuneCountInString(name) > MaxPlaceName:
		return "", fmt.Errorf("%w: a place's name is at most %d characters", ErrInvalid, MaxPlaceName)
	}
	return name, nil
}

// AddPlaces adds names to the site's places, after those it has; a name it
// already has is passed over, whatever its case. Only the site's admins
// may. It is audited as site.update. then, when set, runs in the same
// transaction: an approved proposal records itself there.
func (b *Business) AddPlaces(ctx context.Context, actor auditbus.Actor, a Access, siteID uuid.UUID, names []string, then func(ctx context.Context, tx pgdb.DB) error) ([]string, error) {
	switch {
	case !a.CanView(siteID):
		return nil, ErrNotFound
	case !a.CanAdmin(siteID):
		return nil, ErrForbidden
	}
	clean := make([]string, 0, len(names))
	for _, n := range names {
		n, err := CleanPlace(n)
		if err != nil {
			return nil, err
		}
		clean = append(clean, n)
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("%w: name the place", ErrInvalid)
	}

	var after []string
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		before, err := store.Places(ctx, siteID)
		if err != nil {
			return err
		}
		after = slices.Clone(before)
		for _, n := range clean {
			if !slices.ContainsFunc(after, func(p string) bool { return strings.EqualFold(p, n) }) {
				after = append(after, n)
			}
		}
		if len(after) > MaxPlaces {
			return fmt.Errorf("%w: a site has at most %d places; take one away first", ErrInvalid, MaxPlaces)
		}
		if len(after) > len(before) {
			if err := b.setPlaces(ctx, tx, actor, siteID, before, after); err != nil {
				return err
			}
		}
		if then != nil {
			return then(ctx, tx)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("adding places: %w", err)
	}
	return after, nil
}

// RemovePlace takes name away from the site's places. Only the site's
// admins may; it is audited as site.update.
func (b *Business) RemovePlace(ctx context.Context, actor auditbus.Actor, a Access, siteID uuid.UUID, name string) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	}
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		before, err := b.storer.WithTx(tx).Places(ctx, siteID)
		if err != nil {
			return err
		}
		after := slices.DeleteFunc(slices.Clone(before), func(p string) bool { return p == name })
		if len(after) == len(before) {
			return nil
		}
		return b.setPlaces(ctx, tx, actor, siteID, before, after)
	})
	if err != nil {
		return fmt.Errorf("removing a place: %w", err)
	}
	return nil
}

func (b *Business) setPlaces(ctx context.Context, tx pgdb.DB, actor auditbus.Actor, siteID uuid.UUID, before, after []string) error {
	if err := b.storer.WithTx(tx).SetPlaces(ctx, siteID, after); err != nil {
		return err
	}
	return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
		Actor: actor, Verb: auditbus.SiteUpdate, SiteID: siteID, ObjectType: "site", ObjectID: siteID.String(),
		Before: auditbus.JSON(map[string]any{"places": before}),
		After:  auditbus.JSON(map[string]any{"places": after}),
	})
}
