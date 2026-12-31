package alertbus

import (
	"context"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Rules are a site's alert rules (docs/07, "Rules"): each on or off, with
// its durations. These are the rules whose events exist so far; the rest
// of docs/07's table arrives with the stances that raise their events.
//
// Rules saved before a rule existed don't mention it; they are read over
// DefaultRules, so the new rule starts at belfry's default for them too.
type Rules struct {
	// Sentinel offline: belfry said sentinel.offline; clears on
	// sentinel.back. Urgent when the site has no other sentinel reporting.
	Offline bool `json:"offline"`

	// Probe failing: a probe.failing episode lasting GatewayMinutes (the
	// gateway) or OtherMinutes (DNS, DoT, HTTP); clears on probe.recovered
	// or probe.stopped.
	Probe          bool `json:"probe"`
	GatewayMinutes int  `json:"gateway_minutes"`
	OtherMinutes   int  `json:"other_minutes"`

	// Update rolled back: clears when an admin acknowledges it.
	Rollback bool `json:"rollback"`

	// Join failure loop: JoinCount or more join.failed or join.disconnected
	// on one interface within JoinWithinMinutes; clears after
	// JoinClearMinutes without one.
	Join              bool `json:"join"`
	JoinCount         int  `json:"join_count"`
	JoinWithinMinutes int  `json:"join_within_minutes"`
	JoinClearMinutes  int  `json:"join_clear_minutes"`

	// Drift: a drift.* open for DriftMinutes; clears when the drift does.
	// A wired link's speed and duplex are the wired rule's instead.
	Drift        bool `json:"drift"`
	DriftMinutes int  `json:"drift_minutes"`

	// Wired link degraded: a wired link's speed below the declared speed,
	// or its duplex not the declared one, as soon as the drift opens;
	// clears when the drift does.
	Wired bool `json:"wired"`

	// Stance didn't revert: an active stance still reported 2 minutes
	// after its end; clears when the sentinel reports it no more.
	StanceStuck bool `json:"stance_stuck"`

	// Segmentation broken: a drift.reachability opened by a segmentation
	// run, at once and urgent, since it is a firewall rule that doesn't
	// hold; clears when a run finds it as declared.
	Segmentation bool `json:"segmentation"`

	// Port topology: port.bpdu_seen on an interface whose BPDUs aren't
	// declared expected, or port.second_dhcp; clears when an admin
	// acknowledges it.
	Port bool `json:"port"`
}

// DefaultRules are docs/07's: every rule on, with its numbers.
func DefaultRules() Rules {
	return Rules{
		Offline: true,
		Probe:   true, GatewayMinutes: 5, OtherMinutes: 10,
		Rollback: true,
		Join:     true, JoinCount: 3, JoinWithinMinutes: 10, JoinClearMinutes: 30,
		Drift: true, DriftMinutes: 30,
		Wired:        true,
		StanceStuck:  true,
		Segmentation: true,
		Port:         true,
	}
}

// Check returns r as it is kept, or ErrInvalid with what to change.
func (r Rules) Check() (Rules, error) {
	for _, n := range []struct {
		what     string
		v        int
		min, max int
	}{
		{"the gateway's minutes", r.GatewayMinutes, 1, 1440},
		{"the other probes' minutes", r.OtherMinutes, 1, 1440},
		{"the number of failed joins", r.JoinCount, 1, 100},
		{"the minutes they fall within", r.JoinWithinMinutes, 1, 1440},
		{"the quiet minutes that clear it", r.JoinClearMinutes, 1, 1440},
		{"the drift's minutes", r.DriftMinutes, 1, 1440},
	} {
		if n.v < n.min || n.v > n.max {
			return r, fmt.Errorf("%w: %s must be from %d to %d", ErrInvalid, n.what, n.min, n.max)
		}
	}
	return r, nil
}

// SiteRules reads a site's rules for a person who may see it, and whether
// they are belfry's defaults.
func (b *Business) SiteRules(ctx context.Context, a sitebus.Access, siteID uuid.UUID) (Rules, bool, error) {
	if !a.CanView(siteID) {
		return Rules{}, false, sitebus.ErrNotFound
	}
	r, err := b.storer.Rules(ctx, siteID)
	if err != nil {
		return Rules{}, false, fmt.Errorf("reading a site's alert rules: %w", err)
	}
	if r == nil {
		return DefaultRules(), true, nil
	}
	return *r, false, nil
}

// SetRules changes a site's rules; nil returns it to the defaults. Only
// the site's admins and owners may.
func (b *Business) SetRules(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, r *Rules) error {
	return b.SetRulesThen(ctx, now, actor, a, siteID, r, nil)
}

// SetRulesThen is SetRules with then run in its transaction: approving a
// proposal records the approval with the change it makes.
func (b *Business) SetRulesThen(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID uuid.UUID, r *Rules, then func(ctx context.Context, tx pgdb.DB) error) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}
	if r != nil {
		clean, err := r.Check()
		if err != nil {
			return err
		}
		r = &clean
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		before, err := store.Rules(ctx, siteID)
		if err != nil {
			return err
		}
		if err := store.SetRules(ctx, siteID, r); err != nil {
			return err
		}
		err = b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      auditbus.Actor{Kind: auditbus.ActorPerson, ID: actor.ID.String(), Label: actor.Label()},
			Verb:       auditbus.AlertRuleUpdate,
			SiteID:     siteID,
			ObjectType: "site",
			ObjectID:   siteID.String(),
			Before:     auditbus.JSON(orDefault(before)),
			After:      auditbus.JSON(orDefault(r)),
		})
		if err == nil && then != nil {
			err = then(ctx, tx)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("changing a site's alert rules: %w", err)
	}
	return nil
}

func orDefault(r *Rules) Rules {
	if r == nil {
		return DefaultRules()
	}
	return *r
}
