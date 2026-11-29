// Package proposalbus is what Claude proposes and a site's admins decide
// (docs/08, "Proposal tools" and "A proposal's life"): a stance beyond what
// Claude may start itself, or a stop of one a person started.
//
// A proposal is made in the name of the person whose key Claude uses, and
// only for a site they administer: a viewer's Claude reads and nothing
// more. Any admin of the site approves it, in the console, never with a
// key, so Claude never approves its own. Approving a stance starts it at
// once, as the approver, in one transaction with the approval and its
// audit entry; the stance's end later says whether the proposal finished
// or failed. Not decided within 24 hours, or overtaken by another stance
// on the sentinel, it expires.
package proposalbus

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/mail"
	"github.com/jroedel/belfry/foundation/pgdb"
)

var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid")

	// ErrNotWaiting is a proposal already decided, or expired.
	ErrNotWaiting = errors.New("this proposal isn't waiting for a decision any more")

	// ErrOvertaken is a proposal the sentinel has moved past: it started
	// another stance since, or the stance to stop has ended. Approving one
	// expires it instead.
	ErrOvertaken = errors.New("the sentinel has started another stance since this was proposed, so it expired rather than apply out of date")
)

// life is how long a proposal waits for a decision (docs/08).
const life = 24 * time.Hour

// Proposal is one proposal and what came of it.
type Proposal struct {
	ID         uuid.UUID
	SiteID     uuid.UUID
	SentinelID uuid.UUID
	Kind       Kind

	// Params is what is proposed: StanceParams, or StopParams.
	Params jsontext.Value

	// Reasoning is why, and Effect what will happen, in Claude's words.
	Reasoning string
	Effect    string

	// NeedsPassword says the approver must type the network's password,
	// which the site hasn't saved; Undeclared that the network isn't in
	// the site's declared state, so approving states the site's admins
	// are authorised to test it (docs/01, "The policy").
	NeedsPassword bool
	Undeclared    bool

	By        auditbus.Actor
	CreatedAt time.Time
	ExpiresAt time.Time

	// State is as stored: proposed, applied, declined or expired. Now
	// says what it is now.
	State     State
	DecidedAt time.Time
	DecidedBy auditbus.Actor
	Note      string
	// Changed is an approval that changed what was proposed.
	Changed bool
	// StanceID is the stance an approved stance started, or the one an
	// approved stop ended; Stance is it, read with the proposal.
	StanceID  uuid.UUID
	Stance    sentinelbus.Stance
	HasStance bool
	// Result is why it expired, or failed.
	Result string
}

// Now is where the proposal is: as stored, except that an applied one is
// finished or failed once its stance has ended, and a waiting one past its
// time has expired, even before the sweep says so.
func (p Proposal) Now(now time.Time) State {
	switch {
	case p.State == StateProposed && !now.Before(p.ExpiresAt):
		return StateExpired
	case p.State != StateApplied || !p.HasStance:
		return p.State
	case p.Kind == KindStance && strings.HasPrefix(p.Stance.EndReason, "refused"):
		return StateFailed
	case !p.Stance.Live():
		return StateFinished
	}
	return StateApplied
}

// StanceParams is what a stance proposal proposes.
type StanceParams struct {
	Stance  wire.Stance `json:"stance"`
	Minutes int         `json:"minutes"`

	// One of these, by Stance.
	Connect   *wire.ConnectParams `json:"connect,omitzero"`
	JoinLoop  *JoinLoop           `json:"join_loop,omitzero"`
	Walkabout *Walkabout          `json:"walkabout,omitzero"`

	Segmentation *Segmentation `json:"segmentation,omitzero"`
}

// Segmentation is a proposed segmentation run: the trunk to test, empty
// for the one the declared state has VLANs on.
type Segmentation struct {
	Iface string `json:"iface,omitzero"`
}

// Walkabout is a proposed walkabout: the radio to sample, empty for the
// one that carries the sentinel's link.
type Walkabout struct {
	Iface string `json:"iface,omitzero"`
}

// JoinLoop is a proposed join loop: sentinelbus.JoinLoopRequest's
// parameters.
type JoinLoop struct {
	Network  string             `json:"network"`
	Iface    string             `json:"iface,omitzero"`
	BSSIDs   []string           `json:"bssids,omitzero"`
	Settings []wire.JoinSetting `json:"settings,omitzero"`
	Joins    int                `json:"joins,omitzero"`
	Gap      int                `json:"gap_s,omitzero"`
}

// network is the network a stance proposal joins, and the security it
// says it has.
func (sp StanceParams) network() (name string, security []string) {
	switch {
	case sp.Connect != nil:
		return sp.Connect.Network, []string{sp.Connect.Security}
	case sp.JoinLoop != nil:
		for _, s := range sp.JoinLoop.Settings {
			security = append(security, s.Security)
		}
		if len(security) == 0 {
			security = []string{""}
		}
		return sp.JoinLoop.Network, security
	}
	return "", nil
}

// StopParams is what a stop proposal proposes: ending this stance.
type StopParams struct {
	Stance string      `json:"stance"`
	Kind   wire.Stance `json:"kind"`
	Until  time.Time   `json:"until"`
	By     string      `json:"by"`
}

// Storer keeps proposals.
type Storer interface {
	WithTx(tx pgdb.DB) Storer
	Insert(ctx context.Context, p Proposal) error
	ByID(ctx context.Context, id uuid.UUID) (Proposal, error)
	List(ctx context.Context, siteID uuid.UUID, limit int) ([]Proposal, error)
	// Decide moves a waiting proposal on, and says whether it was waiting.
	Decide(ctx context.Context, p Proposal) (bool, error)
	// Overtaken says whether p's sentinel started a stance after p was
	// made, or, for a stop, the stance to stop has ended.
	Overtaken(ctx context.Context, p Proposal) (bool, error)
	// ExpireDue expires every waiting proposal past its time or
	// overtaken, and returns them.
	ExpireDue(ctx context.Context, now time.Time) ([]Proposal, error)

	MailStorer
}

// InTx runs fn inside one transaction.
type InTx func(ctx context.Context, fn func(tx pgdb.DB) error) error

// Business keeps proposals.
type Business struct {
	log       *slog.Logger
	storer    Storer
	audit     *auditbus.Business
	inTx      InTx
	sentinels *sentinelbus.Business
	sites     *sitebus.Business
	declared  *declaredbus.Business
	alerts    *alertbus.Business

	// mail, baseURL and accessOf mail new proposals (mail.go).
	mail     mail.Sender
	baseURL  string
	accessOf func(ctx context.Context, personID uuid.UUID) (sitebus.Access, error)
}

// New is a Business. It applies approved stances through sentinels, and
// reads the declared networks and saved passwords to say what a proposal
// needs.
func New(log *slog.Logger, storer Storer, audit *auditbus.Business, inTx InTx, sentinels *sentinelbus.Business, sites *sitebus.Business, declared *declaredbus.Business, alerts *alertbus.Business) *Business {
	return &Business{log: log, storer: storer, audit: audit, inTx: inTx, sentinels: sentinels, sites: sites, declared: declared, alerts: alerts}
}

// StanceRequest is a stance to propose.
type StanceRequest struct {
	Params    StanceParams
	Reasoning string
	Effect    string
}

// ProposeStance proposes a stance on a sentinel, as actor, for the site's
// admins to decide.
func (b *Business) ProposeStance(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, req StanceRequest) (Proposal, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Proposal{}, err
	}
	sp := req.Params
	switch {
	case sp.Stance == wire.StanceSegmentation:
		// It tries what the declared state says, on networks the
		// approved version declares: nothing to type, nothing undeclared.
		sp.Connect, sp.JoinLoop, sp.Walkabout = nil, nil, nil
		sp.Segmentation = cmp.Or(sp.Segmentation, &Segmentation{})
		if sp.Minutes < 0 || (sp.Minutes > 0 && (sp.Minutes < 5 || sp.Minutes > 20)) {
			return Proposal{}, fmt.Errorf("%w: a segmentation run lasts 5 to 20 minutes; 0 lets it take what its VLANs need", ErrInvalid)
		}
		params, err := json.Marshal(sp)
		if err != nil {
			return Proposal{}, err
		}
		effect := cmp.Or(strings.TrimSpace(req.Effect), fmt.Sprintf(
			"%s brings each VLAN the declared state names on its trunk up in turn, and tries what must and must not be reachable from it; its own link is left alone.", s.Name))
		return b.propose(ctx, now, actor, s, KindStance, params, req.Reasoning, effect, Proposal{})
	case sp.Stance == wire.StanceWalkabout:
		// Someone carries the sentinel, so only a person can start it,
		// by approving; it joins no network, so needs no password.
		sp.Connect, sp.JoinLoop, sp.Segmentation = nil, nil, nil
		sp.Walkabout = cmp.Or(sp.Walkabout, &Walkabout{})
		sp.Minutes = cmp.Or(sp.Minutes, 30)
		if sp.Minutes < 10 || sp.Minutes > 60 {
			return Proposal{}, fmt.Errorf("%w: a walkabout lasts 10 to 60 minutes", ErrInvalid)
		}
		params, err := json.Marshal(sp)
		if err != nil {
			return Proposal{}, err
		}
		effect := cmp.Or(strings.TrimSpace(req.Effect), fmt.Sprintf(
			"Whoever approves carries %s about for up to %d minutes, tapping each place on the walkabout page; it samples its link every second.", s.Name, sp.Minutes))
		return b.propose(ctx, now, actor, s, KindStance, params, req.Reasoning, effect, Proposal{})
	case sp.Stance == wire.StanceConnect && sp.Connect != nil:
		sp.JoinLoop, sp.Walkabout = nil, nil
		sp.Minutes = cmp.Or(sp.Minutes, 30)
		if sp.Minutes < 5 || sp.Minutes > 240 {
			return Proposal{}, fmt.Errorf("%w: a connect lasts 5 to 240 minutes", ErrInvalid)
		}
	case sp.Stance == wire.StanceJoinLoop && sp.JoinLoop != nil:
		sp.Connect, sp.Walkabout = nil, nil
		if sp.Minutes < 0 || sp.Minutes > 60 {
			return Proposal{}, fmt.Errorf("%w: a join loop lasts at most 60 minutes; 0 lets it take what its joins need", ErrInvalid)
		}
	case sp.Stance == wire.StanceConnect || sp.Stance == wire.StanceJoinLoop:
		return Proposal{}, fmt.Errorf("%w: say the %s's parameters", ErrInvalid, sp.Stance.String())
	case sp.Stance == wire.StancePassive:
		return Proposal{}, fmt.Errorf("%w: passive can't be proposed; to end a stance, propose_stop", ErrInvalid)
	default:
		return Proposal{}, fmt.Errorf("%w: a %s stance can't be proposed yet: sentinels can't run it so far; connect, join loops, walkabouts and segmentation can", ErrInvalid, cmp.Or(sp.Stance.String(), "missing"))
	}

	// A connect to a VLAN joins one the declared state names, with no
	// password: approving it checks the VLAN.
	if sp.Connect != nil && sp.Connect.Via == "vlan" {
		params, err := json.Marshal(sp)
		if err != nil {
			return Proposal{}, err
		}
		return b.propose(ctx, now, actor, s, KindStance, params, req.Reasoning, req.Effect, Proposal{})
	}

	network, security := sp.network()
	network = strings.TrimSpace(network)
	if network == "" || len(network) > 32 {
		return Proposal{}, fmt.Errorf("%w: name the network, 1 to 32 bytes", ErrInvalid)
	}
	n, declared, err := b.declared.SiteNetwork(ctx, siteID, network)
	if err != nil {
		return Proposal{}, err
	}
	p := Proposal{Undeclared: !declared}
	for _, sec := range security {
		if !declared && sec == "" {
			return Proposal{}, fmt.Errorf("%w: %q isn't in the site's declared state, so say its security (open, owe, wpa2-psk, wpa3-sae or wpa3-transition)", ErrInvalid, network)
		}
		sec = cmp.Or(sec, n.Security)
		if sec != "open" && sec != "owe" {
			p.NeedsPassword = true
		}
	}
	if p.NeedsPassword {
		saved, err := b.sites.HasWiFiPassword(ctx, siteID, network)
		if err != nil {
			return Proposal{}, err
		}
		p.NeedsPassword = !saved
	}

	params, err := json.Marshal(sp)
	if err != nil {
		return Proposal{}, err
	}
	return b.propose(ctx, now, actor, s, KindStance, params, req.Reasoning, req.Effect, p)
}

// ProposeStop proposes ending the stance a sentinel runs, as actor: one a
// person or an approval started, which Claude can't stop itself.
func (b *Business) ProposeStop(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, reasoning, effect string) (Proposal, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Proposal{}, err
	}
	st, live, err := b.sentinels.LiveStance(ctx, a, siteID, sentinelID)
	switch {
	case err != nil:
		return Proposal{}, err
	case !live:
		return Proposal{}, fmt.Errorf("%w: %s is passive; there is no stance to stop", ErrInvalid, s.Name)
	case st.By.Kind == auditbus.ActorClaude && actor.Kind == auditbus.ActorClaude:
		return Proposal{}, fmt.Errorf("%w: Claude started this stance, so stop_stance ends it directly", ErrInvalid)
	}
	params, err := json.Marshal(StopParams{Stance: st.ID.String(), Kind: st.Kind, Until: st.Until, By: st.By.Label})
	if err != nil {
		return Proposal{}, err
	}
	effect = cmp.Or(strings.TrimSpace(effect), fmt.Sprintf("%s goes back to passive within seconds of the approval.", s.Name))
	return b.propose(ctx, now, actor, s, KindStop, params, reasoning, effect, Proposal{StanceID: st.ID})
}

func (b *Business) propose(ctx context.Context, now time.Time, actor auditbus.Actor, s sentinelbus.Sentinel, kind Kind, params jsontext.Value, reasoning, effect string, p Proposal) (Proposal, error) {
	reasoning, effect = strings.TrimSpace(reasoning), strings.TrimSpace(effect)
	switch {
	case reasoning == "":
		return Proposal{}, fmt.Errorf("%w: give the reasoning: the admins read it before they decide", ErrInvalid)
	case effect == "":
		return Proposal{}, fmt.Errorf("%w: say what will happen if it is approved, in effect", ErrInvalid)
	case len(reasoning) > 4000 || len(effect) > 1000:
		return Proposal{}, fmt.Errorf("%w: the reasoning is at most 4000 characters and the effect 1000", ErrInvalid)
	}

	p.ID, p.SiteID, p.SentinelID, p.Kind, p.Params = uuid.NewV7(), s.SiteID, s.ID, kind, params
	p.Reasoning, p.Effect, p.By = reasoning, effect, actor
	p.CreatedAt, p.ExpiresAt, p.State = now, now.Add(life), StateProposed

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		if err := b.storer.WithTx(tx).Insert(ctx, p); err != nil {
			return err
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: actor, Verb: auditbus.ProposalCreate, SiteID: p.SiteID, ObjectType: "proposal", ObjectID: p.ID.String(),
			After:  auditbus.JSON(map[string]any{"kind": kind.String(), "sentinel": s.Name, "params": params, "effect": effect}),
			Reason: reasoning,
		})
	})
	if err != nil {
		return Proposal{}, fmt.Errorf("making a proposal: %w", err)
	}
	b.log.Info("a proposal was made", "site", p.SiteID.String(), "kind", kind.String(), "by", actor.Kind.String())
	return p, nil
}

// Approval is an admin's yes, and what they changed.
type Approval struct {
	// Minutes replaces the proposed duration; 0 keeps it.
	Minutes int
	// Password is the network's, when the proposal needs one typed.
	Password string
	// Authorised is the approver's statement, for a network that isn't
	// declared, that the site's admins are authorised to test it.
	Authorised bool
	Note       string
}

// Approve approves a waiting proposal and applies it, as approver: a
// person, in the console. Only the site's admins may.
func (b *Business) Approve(ctx context.Context, now time.Time, approver userbus.Person, a sitebus.Access, siteID, id uuid.UUID, ap Approval) (Proposal, error) {
	p, err := b.waiting(ctx, now, a, siteID, id)
	if err != nil {
		return Proposal{}, err
	}
	if p.Undeclared && !ap.Authorised {
		return Proposal{}, fmt.Errorf("%w: the network isn't in the site's declared state: tick that the site's admins are authorised to test it, or decline", ErrInvalid)
	}
	if over, err := b.storer.Overtaken(ctx, p); err != nil || over {
		if err == nil {
			err = b.expire(ctx, now, p, "overtaken: the sentinel started another stance, or the stance to stop ended")
		}
		return Proposal{}, cmp.Or(err, ErrOvertaken)
	}

	actor := approver.Actor()
	record := func(ctx context.Context, tx pgdb.DB, stanceID uuid.UUID, changed bool) error {
		p.State, p.DecidedAt, p.DecidedBy, p.Note, p.Changed, p.StanceID = StateApplied, now, actor, clip(ap.Note, 1000), changed, stanceID
		decided, err := b.storer.WithTx(tx).Decide(ctx, p)
		switch {
		case err != nil:
			return err
		case !decided:
			return ErrNotWaiting
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: actor, Verb: auditbus.ProposalApprove, SiteID: p.SiteID, ObjectType: "proposal", ObjectID: p.ID.String(),
			After:  auditbus.JSON(map[string]any{"kind": p.Kind.String(), "changed": changed, "minutes": ap.Minutes, "undeclared": p.Undeclared, "authorised": ap.Authorised}),
			Reason: p.Note,
		})
	}
	reason := clip("approved proposal: "+p.Reasoning, 500)

	switch p.Kind {
	case KindStop:
		var sp StopParams
		if err := json.Unmarshal(p.Params, &sp); err != nil {
			return Proposal{}, err
		}
		stanceID, _ := uuid.Parse(sp.Stance)
		err := b.sentinels.StopApproved(ctx, now, actor, a, siteID, p.SentinelID, stanceID, reason, func(ctx context.Context, tx pgdb.DB) error {
			return record(ctx, tx, stanceID, false)
		})
		if errors.Is(err, sentinelbus.ErrOvertaken) {
			return Proposal{}, cmp.Or(b.expire(ctx, now, p, "overtaken: the stance to stop had ended"), ErrOvertaken)
		}
		return p, err

	case KindStance:
		var sp StanceParams
		if err := json.Unmarshal(p.Params, &sp); err != nil {
			return Proposal{}, err
		}
		minutes, changed := sp.Minutes, ap.Minutes != 0 && ap.Minutes != sp.Minutes
		if changed {
			minutes = ap.Minutes
		}
		approved := &sentinelbus.Approved{
			Undeclared: p.Undeclared && ap.Authorised, Password: ap.Password,
			Then: func(ctx context.Context, tx pgdb.DB, st sentinelbus.Stance) error {
				return record(ctx, tx, st.ID, changed)
			},
		}
		switch {
		case sp.Segmentation != nil:
			_, _, err = b.sentinels.StartSegmentation(ctx, now, actor, a, siteID, p.SentinelID, sentinelbus.SegmentationRequest{
				Iface: sp.Segmentation.Iface, For: time.Duration(minutes) * time.Minute, Reason: reason, Approved: approved,
			})
		case sp.Walkabout != nil:
			_, _, err = b.sentinels.StartWalkabout(ctx, now, actor, a, siteID, p.SentinelID, sentinelbus.WalkaboutRequest{
				Iface: sp.Walkabout.Iface, For: time.Duration(minutes) * time.Minute, Reason: reason, Approved: approved,
			})
		case sp.Connect != nil:
			_, err = b.sentinels.Connect(ctx, now, actor, a, siteID, p.SentinelID, sentinelbus.ConnectRequest{
				Params: *sp.Connect, For: time.Duration(minutes) * time.Minute, Reason: reason, Approved: approved,
			})
		case sp.JoinLoop != nil:
			jl := sp.JoinLoop
			_, _, err = b.sentinels.StartJoinLoop(ctx, now, actor, a, siteID, p.SentinelID, sentinelbus.JoinLoopRequest{
				Network: jl.Network, Iface: jl.Iface, BSSIDs: jl.BSSIDs, Settings: jl.Settings, Joins: jl.Joins, Gap: jl.Gap,
				For: time.Duration(minutes) * time.Minute, Reason: reason, Approved: approved,
			})
		default:
			err = fmt.Errorf("%w: this proposal names no stance's parameters", ErrInvalid)
		}
		return p, err

	case KindDeclared:
		var dp DeclaredParams
		if err := json.Unmarshal(p.Params, &dp); err != nil {
			return Proposal{}, err
		}
		_, err := b.declared.ApproveProposed(ctx, now, approver, a, siteID, declaredbus.Proposed{Base: dp.Base, Doc: dp.Doc},
			cmp.Or(strings.TrimSpace(ap.Note), clip("approved proposal: "+p.Reasoning, 1000)), ap.Authorised,
			func(ctx context.Context, tx pgdb.DB) error { return record(ctx, tx, uuid.UUID{}, false) })
		if errors.Is(err, declaredbus.ErrStale) {
			return Proposal{}, cmp.Or(b.expire(ctx, now, p, "overtaken: another version of the declared state was approved since"), ErrOvertaken)
		}
		return p, err

	case KindPlaces:
		var pp PlacesParams
		if err := json.Unmarshal(p.Params, &pp); err != nil {
			return Proposal{}, err
		}
		_, err := b.sites.AddPlaces(ctx, actor, a, siteID, pp.Names, func(ctx context.Context, tx pgdb.DB) error {
			return record(ctx, tx, uuid.UUID{}, false)
		})
		return p, err

	case KindSettings:
		var sp SettingsParams
		if err := json.Unmarshal(p.Params, &sp); err != nil {
			return Proposal{}, err
		}
		if over, err := b.settingsMoved(ctx, a, siteID, sp); err != nil || over {
			if err == nil {
				err = b.expire(ctx, now, p, "overtaken: the site's settings changed since")
			}
			return Proposal{}, cmp.Or(err, ErrOvertaken)
		}
		then := func(ctx context.Context, tx pgdb.DB) error { return record(ctx, tx, uuid.UUID{}, false) }
		switch {
		case sp.Probes != nil:
			err = b.sites.SetProbesThen(ctx, now, approver, a, siteID, sp.Probes, then)
		case sp.Rules != nil:
			err = b.alerts.SetRulesThen(ctx, now, approver, a, siteID, sp.Rules, then)
		}
		return p, err
	}
	return Proposal{}, fmt.Errorf("%w: a %s proposal can't be applied by this belfry", ErrInvalid, p.Kind.String())
}

// Decline declines a waiting proposal, as approver, with a note for
// Claude and the audit.
func (b *Business) Decline(ctx context.Context, now time.Time, approver userbus.Person, a sitebus.Access, siteID, id uuid.UUID, note string) error {
	p, err := b.waiting(ctx, now, a, siteID, id)
	if err != nil {
		return err
	}
	actor := approver.Actor()
	p.State, p.DecidedAt, p.DecidedBy, p.Note = StateDeclined, now, actor, clip(strings.TrimSpace(note), 1000)
	return b.inTx(ctx, func(tx pgdb.DB) error {
		decided, err := b.storer.WithTx(tx).Decide(ctx, p)
		switch {
		case err != nil:
			return err
		case !decided:
			return ErrNotWaiting
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: actor, Verb: auditbus.ProposalDecline, SiteID: p.SiteID, ObjectType: "proposal", ObjectID: p.ID.String(),
			Reason: p.Note,
		})
	})
}

// Proposals is a site's proposals, newest first, for a person who may see
// it.
func (b *Business) Proposals(ctx context.Context, a sitebus.Access, siteID uuid.UUID, limit int) ([]Proposal, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	list, err := b.storer.List(ctx, siteID, limit)
	if err != nil {
		return nil, fmt.Errorf("reading proposals: %w", err)
	}
	for i := range list {
		if err := b.withStance(ctx, a, &list[i]); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// Proposal is one of a site's proposals, for a person who may see it.
func (b *Business) Proposal(ctx context.Context, a sitebus.Access, siteID, id uuid.UUID) (Proposal, error) {
	if !a.CanView(siteID) {
		return Proposal{}, sitebus.ErrNotFound
	}
	p, err := b.storer.ByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && p.SiteID != siteID):
		return Proposal{}, sitebus.ErrNotFound
	case err != nil:
		return Proposal{}, fmt.Errorf("reading a proposal: %w", err)
	}
	return p, b.withStance(ctx, a, &p)
}

func (b *Business) withStance(ctx context.Context, a sitebus.Access, p *Proposal) error {
	if p.StanceID == (uuid.UUID{}) || p.State != StateApplied {
		return nil
	}
	st, err := b.sentinels.StanceOf(ctx, a, p.SiteID, p.StanceID)
	if err != nil {
		return err
	}
	p.Stance, p.HasStance = st, true
	return nil
}

// Expire expires every waiting proposal past its 24 hours or overtaken,
// each audited as proposal.expire by belfry, and says how many.
func (b *Business) Expire(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		list, err := b.storer.WithTx(tx).ExpireDue(ctx, now)
		if err != nil {
			return err
		}
		n = len(list)
		for _, p := range list {
			if err := b.recordExpiry(ctx, tx, p); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("expiring proposals: %w", err)
	}
	return n, nil
}

func (b *Business) expire(ctx context.Context, now time.Time, p Proposal, why string) error {
	p.State, p.DecidedAt, p.Result = StateExpired, now, why
	return b.inTx(ctx, func(tx pgdb.DB) error {
		decided, err := b.storer.WithTx(tx).Decide(ctx, p)
		if err != nil || !decided {
			return err
		}
		return b.recordExpiry(ctx, tx, p)
	})
}

func (b *Business) recordExpiry(ctx context.Context, tx pgdb.DB, p Proposal) error {
	return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
		Actor: auditbus.Actor{Kind: auditbus.ActorBelfry, Label: "belfry"}, Verb: auditbus.ProposalExpire,
		SiteID: p.SiteID, ObjectType: "proposal", ObjectID: p.ID.String(), Reason: p.Result,
	})
}

// waiting is a proposal an admin of the site may decide now.
func (b *Business) waiting(ctx context.Context, now time.Time, a sitebus.Access, siteID, id uuid.UUID) (Proposal, error) {
	switch {
	case !a.CanView(siteID):
		return Proposal{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return Proposal{}, sitebus.ErrForbidden
	}
	p, err := b.Proposal(ctx, a, siteID, id)
	switch {
	case err != nil:
		return Proposal{}, err
	case p.Now(now) == StateExpired && p.State == StateProposed:
		return Proposal{}, cmp.Or(b.expire(ctx, now, p, "not decided within 24 hours"), ErrNotWaiting)
	case p.State != StateProposed:
		return Proposal{}, ErrNotWaiting
	}
	return p, nil
}

// adminSentinel is the site's sentinel, in use, for one of its admins.
func (b *Business) adminSentinel(ctx context.Context, a sitebus.Access, siteID, sentinelID uuid.UUID) (sentinelbus.Sentinel, error) {
	switch {
	case !a.CanView(siteID):
		return sentinelbus.Sentinel{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sentinelbus.Sentinel{}, fmt.Errorf("%w: only the site's admins make proposals; a viewer's Claude reads and nothing more", sitebus.ErrForbidden)
	}
	s, err := b.sentinels.Sentinel(ctx, a, siteID, sentinelID)
	switch {
	case err != nil:
		return sentinelbus.Sentinel{}, err
	case !s.RetiredAt.IsZero():
		return sentinelbus.Sentinel{}, fmt.Errorf("%w: %s is retired", ErrInvalid, s.Name)
	}
	return s, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
