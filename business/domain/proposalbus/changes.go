package proposalbus

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// Proposals that change a site rather than a sentinel (docs/08): a new
// version of its declared state, or new probe targets or alert rules.
// Approving one makes the change as the approver, in the same transaction
// as the approval, through the bus that owns it, which checks it as it
// would an admin's own.

// DeclaredParams is a proposed declared state: the whole document, made
// from version Base, and what it changes, for the admins to read.
type DeclaredParams struct {
	Base    int                  `json:"base"`
	Doc     declaredbus.Doc      `json:"doc"`
	Changes []declaredbus.Change `json:"changes"`
}

// SettingsParams is a proposed change to a site's settings: its probe
// targets or its alert rules, one at a time, with what they are now, so a
// change made since overtakes it.
type SettingsParams struct {
	Probes *wire.Probes    `json:"probes,omitzero"`
	Rules  *alertbus.Rules `json:"rules,omitzero"`

	ProbesBefore *wire.Probes    `json:"probes_before,omitzero"`
	RulesBefore  *alertbus.Rules `json:"rules_before,omitzero"`
}

// ProposeDeclared proposes a new version of the site's declared state, as
// actor: the whole document, edited from the current version.
func (b *Business) ProposeDeclared(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID uuid.UUID, p declaredbus.Proposed, reasoning, effect string) (Proposal, error) {
	if err := adminOf(a, siteID); err != nil {
		return Proposal{}, err
	}
	clean, changes, err := b.declared.CheckProposed(ctx, a, siteID, p)
	switch {
	case errors.Is(err, declaredbus.ErrStale):
		return Proposal{}, fmt.Errorf("%w: base is not the current version; read declared_state again and edit that", ErrInvalid)
	case errors.Is(err, declaredbus.ErrInvalid):
		return Proposal{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	case err != nil:
		return Proposal{}, err
	}
	params, err := json.Marshal(DeclaredParams{Base: clean.Base, Doc: clean.Doc, Changes: changes})
	if err != nil {
		return Proposal{}, err
	}
	if effect == "" {
		effect = fmt.Sprintf("The declared state becomes version %d, with %d changes; drift is checked against it at once.", clean.Base+1, len(changes))
	}
	return b.propose(ctx, now, actor, sentinelbus.Sentinel{SiteID: siteID}, KindDeclared, params, reasoning, effect, Proposal{})
}

// ProposeSettings proposes new probe targets or alert rules for the site,
// as actor. Each is checked as the console checks an admin's.
func (b *Business) ProposeSettings(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID uuid.UUID, sp SettingsParams, reasoning, effect string) (Proposal, error) {
	if err := adminOf(a, siteID); err != nil {
		return Proposal{}, err
	}
	switch {
	case (sp.Probes == nil) == (sp.Rules == nil):
		return Proposal{}, fmt.Errorf("%w: propose probe targets or alert rules, one at a time", ErrInvalid)
	case sp.Probes != nil:
		clean, err := sitebus.CheckProbes(*sp.Probes)
		if err != nil {
			return Proposal{}, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		cur, err := b.sites.Probes(ctx, a, siteID)
		if err != nil {
			return Proposal{}, err
		}
		sp.Probes, sp.ProbesBefore = &clean, &cur.Probes
	default:
		clean, err := sp.Rules.Check()
		if err != nil {
			return Proposal{}, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		cur, _, err := b.alerts.SiteRules(ctx, a, siteID)
		if err != nil {
			return Proposal{}, err
		}
		sp.Rules, sp.RulesBefore = &clean, &cur
	}
	params, err := json.Marshal(sp)
	if err != nil {
		return Proposal{}, err
	}
	return b.propose(ctx, now, actor, sentinelbus.Sentinel{SiteID: siteID}, KindSettings, params, reasoning, effect, Proposal{})
}

// settingsMoved reports whether what a settings proposal changes has
// changed since it was proposed.
func (b *Business) settingsMoved(ctx context.Context, a sitebus.Access, siteID uuid.UUID, sp SettingsParams) (bool, error) {
	if sp.Probes != nil {
		cur, err := b.sites.Probes(ctx, a, siteID)
		return err == nil && sp.ProbesBefore != nil && !reflect.DeepEqual(cur.Probes, *sp.ProbesBefore), err
	}
	cur, _, err := b.alerts.SiteRules(ctx, a, siteID)
	return err == nil && sp.RulesBefore != nil && !reflect.DeepEqual(cur, *sp.RulesBefore), err
}

func adminOf(a sitebus.Access, siteID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return fmt.Errorf("%w: only the site's admins make proposals; a viewer's Claude reads and nothing more", sitebus.ErrForbidden)
	}
	return nil
}

// PlacesParams is what a places proposal proposes: names to add to the
// site's places, for walkabouts.
type PlacesParams struct {
	Names []string `json:"names"`
}

// ProposePlaces proposes adding names to the site's places, as actor.
func (b *Business) ProposePlaces(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID uuid.UUID, names []string, reasoning, effect string) (Proposal, error) {
	if err := adminOf(a, siteID); err != nil {
		return Proposal{}, err
	}
	have, err := b.sites.Places(ctx, a, siteID)
	if err != nil {
		return Proposal{}, err
	}
	var add []string
	for _, n := range names {
		n, err := sitebus.CleanPlace(n)
		if err != nil {
			return Proposal{}, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if !slices.ContainsFunc(slices.Concat(have, add), func(p string) bool { return strings.EqualFold(p, n) }) {
			add = append(add, n)
		}
	}
	switch {
	case len(add) == 0:
		return Proposal{}, fmt.Errorf("%w: name at least one place the site doesn't have yet; it has %q", ErrInvalid, have)
	case len(have)+len(add) > sitebus.MaxPlaces:
		return Proposal{}, fmt.Errorf("%w: a site has at most %d places, and this one has %d", ErrInvalid, sitebus.MaxPlaces, len(have))
	}
	params, err := json.Marshal(PlacesParams{Names: add})
	if err != nil {
		return Proposal{}, err
	}
	effect = cmp.Or(strings.TrimSpace(effect), "The walkabout page gets a button for each: "+strings.Join(add, ", ")+".")
	return b.propose(ctx, now, actor, sentinelbus.Sentinel{SiteID: siteID}, KindPlaces, params, reasoning, effect, Proposal{})
}
