package sentinelbus

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Active stances, belfry's side (docs/04, "Stances"; docs/05, "Commands").
// A stance is a row: belfry sends stance.set from it until the sentinel
// answers, and stance.stop while a stop is asked for. The sentinel ends a
// stance by itself (its time is up, it finished, it lost belfry) and says
// so with stance.ended or stance.reverted, which end the row.

// Stance is one active stance belfry asked a sentinel to run.
type Stance struct {
	ID         uuid.UUID
	SentinelID uuid.UUID
	SiteID     uuid.UUID
	Kind       wire.Stance
	Params     jsontext.Value
	// Sealed is a password sealed to the sentinel's key, kept until the
	// sentinel accepts the stance.
	Sealed []byte
	Until  time.Time

	// AuditID is the stance.switch entry that started it; By is who did,
	// and Reason why.
	AuditID uuid.UUID
	By      auditbus.Actor
	Reason  string

	CreatedAt time.Time
	// AcceptedAt is when the sentinel said it started; zero until then.
	AcceptedAt time.Time
	// StopRequestedAt is when a person asked for it to stop; zero if
	// nobody has.
	StopRequestedAt time.Time
	// EndedAt is when it ended, zero while it is live, and EndReason how:
	// finished, stopped, replaced, timer, offline, unreachable, restarted,
	// or refused with the sentinel's reason.
	EndedAt   time.Time
	EndReason string
}

// Live reports whether the stance hasn't ended.
func (s Stance) Live() bool { return s.EndedAt.IsZero() }

// StanceCommand starts a stance.set's id, and stopCommand a stance.stop's;
// the stance's id follows.
const (
	stanceCommand = "stance-"
	stopCommand   = "stop-"
)

// Limits on a stance's length: every active stance has an end, and none
// is longer than docs/04's longest (connect, 4 hours).
const (
	minStance = time.Minute
	maxStance = 4 * time.Hour
)

// NewStance is a request to start a stance.
type NewStance struct {
	Kind   wire.Stance
	Params jsontext.Value
	For    time.Duration
	Sealed []byte
	Reason string
}

// StartStance asks a sentinel to run a stance for req.For, replacing any it
// is running, as actor. Only the site's admins and owners may; a connect
// goes through Connect, which checks its network first. The switch is
// audited as stance.switch, and the sentinel hears of it within its long
// poll.
func (b *Business) StartStance(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, req NewStance) (Stance, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Stance{}, err
	}
	if err := b.claudeMay(ctx, actor, siteID); err != nil {
		return Stance{}, err
	}
	return b.startStance(ctx, now, actor, s, siteID, req, b.claudeGuard(actor), nil)
}

// startStance starts req on s. guard, when set, decides inside the
// transaction, with the sentinel's row locked, whether actor may replace
// the stance that runs: two starts at once take turns, so neither sees a
// stale "passive". then, when set, adds what goes with the stance in the
// same transaction, such as its test run.
func (b *Business) startStance(ctx context.Context, now time.Time, actor auditbus.Actor, s Sentinel, siteID uuid.UUID, req NewStance, guard stanceGuard, then func(ctx context.Context, tx pgdb.DB, store Storer, st Stance) error) (Stance, error) {
	switch {
	case !req.Kind.Known() || req.Kind == wire.StancePassive:
		return Stance{}, fmt.Errorf("%w: %q is not an active stance", ErrInvalid, req.Kind.String())
	case req.For < minStance || req.For > maxStance:
		return Stance{}, fmt.Errorf("%w: a stance lasts from %v to %v", ErrInvalid, minStance, maxStance)
	case len(req.Params) > 0 && !req.Params.IsValid():
		return Stance{}, fmt.Errorf("%w: the stance's parameters aren't JSON", ErrInvalid)
	}

	st := Stance{
		ID: uuid.NewV7(), SentinelID: s.ID, SiteID: siteID, Kind: req.Kind, Params: req.Params, Sealed: req.Sealed,
		Until: now.Add(req.For).UTC().Truncate(time.Second), AuditID: uuid.NewV7(), By: actor,
		Reason: clip(req.Reason, 500), CreatedAt: now,
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		if _, err := store.LockSentinel(ctx, s.ID); err != nil {
			return err
		}
		cur, err := liveStance(ctx, store, s.ID)
		if err != nil {
			return err
		}
		if guard != nil {
			if err := guard(ctx, store, now, s, cur); err != nil {
				return err
			}
		}
		if cur != nil {
			if _, err := store.EndStance(ctx, cur.ID, now, "replaced"); err != nil {
				return err
			}
		}
		if err := store.InsertStance(ctx, st); err != nil {
			return err
		}
		if then != nil {
			if err := then(ctx, tx, store, st); err != nil {
				return err
			}
		}

		after := map[string]any{"stance": st.Kind.String(), "until": st.Until, "sentinel": s.Name}
		if len(st.Params) > 0 {
			after["params"] = st.Params
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			ID: st.AuditID, Actor: actor, Verb: auditbus.StanceSwitch, SiteID: siteID,
			ObjectType: "stance", ObjectID: st.ID.String(), After: auditbus.JSON(after), Reason: st.Reason,
		})
	})
	if err != nil {
		return Stance{}, fmt.Errorf("starting a stance: %w", err)
	}

	b.log.Info("a stance was started", "sentinel", s.ID.String(), "stance", st.Kind.String(), "until", st.Until, "by", actor.Kind.String())
	b.WakeSite(siteID)
	return st, nil
}

// liveStance is the sentinel's live stance, nil while it is passive.
func liveStance(ctx context.Context, store Storer, sentinelID uuid.UUID) (*Stance, error) {
	cur, err := store.LiveStance(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return &cur, nil
}

// StopStance asks a sentinel to end its live stance now, as actor. Only the
// site's admins and owners may, and Claude only a stance Claude started
// (docs/08). The sentinel ends it within its long poll and says so; the
// stop is audited now, as stance.stop.
func (b *Business) StopStance(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, reason string) error {
	return b.stopStance(ctx, now, actor, a, siteID, sentinelID, reason, uuid.UUID{}, nil)
}

// ErrOvertaken is a stance to stop that is no longer the one running.
var ErrOvertaken = errors.New("overtaken")

// StopApproved stops stanceID on approving a proposal to stop it, as the
// approver, with then in the stop's transaction. A sentinel that runs
// another stance by now answers ErrOvertaken.
func (b *Business) StopApproved(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID, stanceID uuid.UUID, reason string, then func(ctx context.Context, tx pgdb.DB) error) error {
	return b.stopStance(ctx, now, actor, a, siteID, sentinelID, reason, stanceID, then)
}

func (b *Business) stopStance(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, reason string, only uuid.UUID, then func(ctx context.Context, tx pgdb.DB) error) error {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return err
	}
	guard := stopGuard(actor)

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		if _, err := store.LockSentinel(ctx, s.ID); err != nil {
			return err
		}
		cur, err := liveStance(ctx, store, s.ID)
		switch {
		case err != nil:
			return err
		case only != (uuid.UUID{}) && (cur == nil || cur.ID != only):
			return ErrOvertaken
		case cur == nil:
			return fmt.Errorf("%w: %s is passive; there is no stance to stop", ErrInvalid, s.Name)
		}
		if guard != nil {
			if err := guard(ctx, store, now, s, cur); err != nil {
				return err
			}
		}
		asked, err := store.RequestStop(ctx, cur.ID, now)
		if err != nil || !asked {
			if err == nil && then != nil {
				// Someone asked already; the approval still stands.
				return then(ctx, tx)
			}
			return err
		}
		err = b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: actor, Verb: auditbus.StanceStop, SiteID: siteID, ObjectType: "stance", ObjectID: cur.ID.String(),
			Before: auditbus.JSON(map[string]any{"stance": cur.Kind.String(), "until": cur.Until, "sentinel": s.Name}),
			Reason: clip(reason, 500),
		})
		if err == nil && then != nil {
			err = then(ctx, tx)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("stopping a stance: %w", err)
	}

	b.WakeSite(siteID)
	return nil
}

// LiveStance is the sentinel's live stance, for a person who may see the
// site; ok is false while it is passive.
func (b *Business) LiveStance(ctx context.Context, a sitebus.Access, siteID, sentinelID uuid.UUID) (Stance, bool, error) {
	if !a.CanView(siteID) {
		return Stance{}, false, sitebus.ErrNotFound
	}
	st, err := b.storer.LiveStance(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Stance{}, false, nil
	case err != nil:
		return Stance{}, false, fmt.Errorf("reading a stance: %w", err)
	case st.SiteID != siteID:
		return Stance{}, false, sitebus.ErrNotFound
	}
	return st, true, nil
}

// StanceOf is one of the site's stances, live or ended, for a person who
// may see the site.
func (b *Business) StanceOf(ctx context.Context, a sitebus.Access, siteID, stanceID uuid.UUID) (Stance, error) {
	if !a.CanView(siteID) {
		return Stance{}, sitebus.ErrNotFound
	}
	st, err := b.storer.StanceByID(ctx, stanceID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && st.SiteID != siteID):
		return Stance{}, sitebus.ErrNotFound
	case err != nil:
		return Stance{}, fmt.Errorf("reading a stance: %w", err)
	}
	return st, nil
}

// LiveStances is each of the site's sentinels' live stance, by sentinel,
// for a person who may see the site.
func (b *Business) LiveStances(ctx context.Context, a sitebus.Access, siteID uuid.UUID) (map[uuid.UUID]Stance, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	list, err := b.storer.LiveStances(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("reading stances: %w", err)
	}
	out := make(map[uuid.UUID]Stance, len(list))
	for _, st := range list {
		out[st.SentinelID] = st
	}
	return out, nil
}

// adminSentinel is the site's sentinel, in use, for one of its admins.
func (b *Business) adminSentinel(ctx context.Context, a sitebus.Access, siteID, sentinelID uuid.UUID) (Sentinel, error) {
	switch {
	case !a.CanView(siteID):
		return Sentinel{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return Sentinel{}, sitebus.ErrForbidden
	}
	s, err := b.storer.SentinelByID(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && s.SiteID != siteID):
		return Sentinel{}, sitebus.ErrNotFound
	case err != nil:
		return Sentinel{}, fmt.Errorf("reading a sentinel: %w", err)
	case !s.RetiredAt.IsZero():
		return Sentinel{}, fmt.Errorf("%w: %s is retired", ErrInvalid, s.Name)
	}
	return s, nil
}

// stanceCommands is what s's live stance asks of it: stance.stop while a
// stop is asked for, otherwise stance.set until the sentinel has answered.
func (b *Business) stanceCommands(ctx context.Context, s Sentinel) ([]wire.Command, error) {
	st, err := b.storer.LiveStance(ctx, s.ID)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, err
	}

	if !st.StopRequestedAt.IsZero() {
		body, err := json.Marshal(wire.StanceStop{ID: st.ID.String()})
		if err != nil {
			return nil, err
		}
		return []wire.Command{{ID: stopCommand + st.ID.String(), Kind: wire.CommandStanceStop, Body: body}}, nil
	}
	if !st.AcceptedAt.IsZero() {
		return b.tagCommands(ctx, st)
	}

	body, err := json.Marshal(wire.StanceSet{
		ID: st.ID.String(), Stance: st.Kind, Params: st.Params, Until: st.Until, Sealed: st.Sealed, Audit: st.AuditID.String(),
	})
	if err != nil {
		return nil, err
	}
	return []wire.Command{{ID: stanceCommand + st.ID.String(), Kind: wire.CommandStanceSet, Body: body}}, nil
}

// ackStance records s's answer to a stance command; ok is false when id is
// no stance command.
func (b *Business) ackStance(ctx context.Context, now time.Time, s Sentinel, a wire.Ack) (ok bool, err error) {
	raw, isSet := strings.CutPrefix(a.ID, stanceCommand)
	if !isSet {
		var isStop bool
		if raw, isStop = strings.CutPrefix(a.ID, stopCommand); !isStop {
			return false, nil
		}
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return false, nil
	}

	st, err := b.storer.StanceByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && st.SentinelID != s.ID):
		b.log.Warn("a sentinel answered a stance belfry doesn't know", "sentinel", s.ID.String(), "command", clip(a.ID, 80))
		return true, nil
	case err != nil:
		return true, err
	case !st.Live():
		return true, nil
	}

	switch {
	case isSet && a.Outcome == wire.OutcomeRefused:
		why := "refused: " + clip(a.Reason, 200)
		b.log.Warn("a sentinel refused a stance", "sentinel", s.ID.String(), "stance", st.Kind.String(), "why", clip(a.Reason, 200))
		_, err = b.storer.EndStance(ctx, st.ID, now, why)
	case isSet:
		err = b.storer.AcceptStance(ctx, st.ID, now)
	case a.Outcome == wire.OutcomeRefused:
		// A stop the sentinel can't carry out leaves the stance to end at
		// its time, as it will by itself.
		b.log.Warn("a sentinel refused to stop a stance", "sentinel", s.ID.String(), "why", clip(a.Reason, 200))
		_, err = b.storer.EndStance(ctx, st.ID, now, "stopped")
	default:
		_, err = b.storer.EndStance(ctx, st.ID, now, "stopped")
	}
	if err != nil {
		return true, fmt.Errorf("recording a sentinel's answer to a stance: %w", err)
	}
	return true, nil
}

// stanceEnded ends a live stance that a batch says ended (stance.ended or
// stance.reverted), within the batch's transaction. One the sentinel ended
// by itself is audited as stance.revert, by the sentinel; one a person
// stopped was audited when they asked.
func (b *Business) stanceEnded(ctx context.Context, tx pgdb.DB, s Sentinel, item wire.Item) error {
	if item.Type != "stance.ended" && item.Type != "stance.reverted" {
		return nil
	}
	var body struct{ ID, Stance, Why string }
	if json.Unmarshal(item.Body, &body, json.MatchCaseInsensitiveNames(true)) != nil {
		return nil
	}
	id, err := uuid.Parse(body.ID)
	if err != nil {
		return nil
	}

	store := b.storer.WithTx(tx)
	st, err := store.StanceByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && (st.SentinelID != s.ID || !st.Live())):
		return nil
	case err != nil:
		return err
	}

	why := clip(cmp.Or(body.Why, "finished"), 40)
	ended, err := store.EndStance(ctx, st.ID, item.At, why)
	if err != nil || !ended || why == "stopped" {
		return err
	}
	return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
		Actor: auditbus.Actor{Kind: auditbus.ActorSentinel, ID: s.ID.String(), Label: s.Name},
		Verb:  auditbus.StanceRevert, SiteID: s.SiteID, ObjectType: "stance", ObjectID: st.ID.String(),
		Before: auditbus.JSON(map[string]any{"stance": st.Kind.String(), "until": st.Until, "sentinel": s.Name}),
		Reason: why,
	})
}
