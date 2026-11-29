package sentinelbus

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Walkabouts (docs/04, "Walkabout"; docs/09, "On a phone"). A person
// carries a sentinel from room to room, tapping the place they are in on
// their phone. The sentinel samples its link once a second and scans every
// 30 seconds, and stamps each with the tag it was last sent. belfry keeps
// the tags, sends the current one as place.tag, and sums the samples up by
// place.
//
// The sentinel stamps a sample with the tag's id rather than belfry
// matching samples to tags by time afterwards. A tap reaches the sentinel
// within a second or two over the long poll, and the sample is then
// stamped where it was taken, so neither clock nor a slow batch can put a
// sample in the wrong room. A tag undone within its minute counts for
// nothing: its samples belong to the tag before it, and belfry sends that
// one as the current tag again.

// Bounds on a walkabout (docs/04: 10 to 60 minutes).
const (
	walkMin     = 10 * time.Minute
	walkMax     = time.Hour
	walkDefault = 30 * time.Minute

	// undoFor is how long a tag can be undone (docs/09).
	undoFor = time.Minute

	// tagCommand starts a place.tag's id: "tag-<run>-<tag>", with "none"
	// for no tag. The id names what is sent, so the run keeps only the
	// last one the sentinel answered.
	tagCommand = "tag-"
	noTag      = "none"
)

// WalkaboutRequest is a walkabout to start.
type WalkaboutRequest struct {
	// Iface is the radio to sample; empty samples the one that carries
	// the sentinel's link.
	Iface string

	// For is how long it lasts: 10 to 60 minutes, 30 unless given.
	For    time.Duration
	Reason string

	// Approved is set when a person starts it by approving a proposal.
	// Claude can't start a walkabout otherwise: someone has to carry the
	// sentinel.
	Approved *Approved
}

// StartWalkabout starts a walkabout on a sentinel, with its test run, as
// actor: one of the site's admins, from the console or by approving a
// proposal.
func (b *Business) StartWalkabout(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, req WalkaboutRequest) (Stance, TestRun, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	if actor.Kind == auditbus.ActorClaude && req.Approved == nil {
		return Stance{}, TestRun{}, fmt.Errorf("%w: a walkabout needs someone to carry the sentinel; propose it with propose_stance", sitebus.ErrForbidden)
	}
	req.For = cmp.Or(req.For, walkDefault)
	if req.For < walkMin || req.For > walkMax {
		return Stance{}, TestRun{}, fmt.Errorf("%w: a walkabout lasts 10 to 60 minutes", ErrInvalid)
	}
	if len(s.Capabilities) > 0 && !slices.ContainsFunc(s.Capabilities, func(c wire.Capability) bool {
		return c.Wireless && (req.Iface == "" || c.Iface == req.Iface)
	}) {
		return Stance{}, TestRun{}, fmt.Errorf("%w: %s has no Wi-Fi radio %s to sample", ErrInvalid, s.Name, cmp.Or(req.Iface, "it reports"))
	}

	run := TestRun{ID: uuid.NewV7(), SiteID: siteID, SentinelID: s.ID, Kind: wire.StanceWalkabout, StartedAt: now}
	params, err := json.Marshal(wire.WalkaboutParams{Iface: req.Iface, Run: run.ID.String()})
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	run.Params = params

	st, err := b.startStance(ctx, now, actor, s, siteID,
		NewStance{Kind: wire.StanceWalkabout, Params: params, For: req.For, Reason: req.Reason},
		nil, func(ctx context.Context, tx pgdb.DB, store Storer, st Stance) error {
			run.StanceID = st.ID
			if err := store.InsertTestRun(ctx, run); err != nil {
				return err
			}
			if then := req.Approved.then(); then != nil {
				return then(ctx, tx, store, st)
			}
			return nil
		})
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	run.Stance = st
	return st, run, nil
}

// PlaceTag is a tap on a place during a walkabout: the sentinel is in
// Place from At.
type PlaceTag struct {
	ID    uuid.UUID
	RunID uuid.UUID
	Place string
	At    time.Time
	By    auditbus.Actor

	// UndoneAt is when it was undone; zero while it counts.
	UndoneAt time.Time
}

// Undoable reports whether t can still be undone at now.
func (t PlaceTag) Undoable(now time.Time) bool {
	return t.UndoneAt.IsZero() && now.Sub(t.At) < undoFor
}

// walk is a live walkabout of the site's, for a person who may tag it.
func (b *Business) walk(ctx context.Context, a sitebus.Access, siteID, runID uuid.UUID) (TestRun, error) {
	switch {
	case !a.CanView(siteID):
		return TestRun{}, sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		// Viewers watch a walkabout without tapping (docs/01).
		return TestRun{}, sitebus.ErrForbidden
	}
	r, err := b.storer.TestRunByID(ctx, runID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && (r.SiteID != siteID || r.Kind != wire.StanceWalkabout)):
		return TestRun{}, sitebus.ErrNotFound
	case err != nil:
		return TestRun{}, fmt.Errorf("reading a walkabout: %w", err)
	}
	if r.Stance, err = b.storer.StanceByID(ctx, r.StanceID); err != nil {
		return TestRun{}, fmt.Errorf("reading a walkabout's stance: %w", err)
	}
	if !r.Stance.Live() {
		return TestRun{}, fmt.Errorf("%w: this walkabout has ended", ErrInvalid)
	}
	return r, nil
}

// Tag records that a live walkabout's sentinel is in place from now, and
// has it sent within seconds.
func (b *Business) Tag(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, runID uuid.UUID, place string) (PlaceTag, error) {
	r, err := b.walk(ctx, a, siteID, runID)
	if err != nil {
		return PlaceTag{}, err
	}
	place, err = sitebus.CleanPlace(place)
	if err != nil {
		return PlaceTag{}, err
	}
	t := PlaceTag{ID: uuid.NewV7(), RunID: r.ID, Place: place, At: now, By: actor}
	if err := b.storer.InsertPlaceTag(ctx, t); err != nil {
		return PlaceTag{}, fmt.Errorf("recording a place tag: %w", err)
	}
	b.wake.wake(siteID)
	return t, nil
}

// Untag undoes a tag within its minute: its samples belong to the tag
// before it, which the sentinel is sent again.
func (b *Business) Untag(ctx context.Context, now time.Time, a sitebus.Access, siteID, runID, tagID uuid.UUID) error {
	r, err := b.walk(ctx, a, siteID, runID)
	if err != nil {
		return err
	}
	undone, err := b.storer.UndoPlaceTag(ctx, r.ID, tagID, now, now.Add(-undoFor))
	switch {
	case err != nil:
		return fmt.Errorf("undoing a place tag: %w", err)
	case !undone:
		return fmt.Errorf("%w: a tag can be undone for a minute after it is tapped", ErrInvalid)
	}
	b.wake.wake(siteID)
	return nil
}

// PlaceTags is a walkabout's tags, oldest first, for a person who may see
// the site.
func (b *Business) PlaceTags(ctx context.Context, a sitebus.Access, siteID, runID uuid.UUID) ([]PlaceTag, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	tags, err := b.storer.PlaceTags(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("reading place tags: %w", err)
	}
	return tags, nil
}

// current is the tag that counts now: the newest not undone.
func current(tags []PlaceTag) (PlaceTag, bool) {
	for _, tag := range slices.Backward(tags) {
		if tag.UndoneAt.IsZero() {
			return tag, true
		}
	}
	return PlaceTag{}, false
}

// tagCommands is the place.tag a live, accepted walkabout's sentinel
// hasn't answered yet: the current tag, once it differs from the last one
// sent.
func (b *Business) tagCommands(ctx context.Context, st Stance) ([]wire.Command, error) {
	if st.Kind != wire.StanceWalkabout {
		return nil, nil
	}
	var p wire.WalkaboutParams
	if err := json.Unmarshal(st.Params, &p); err != nil {
		return nil, nil
	}
	runID, err := uuid.Parse(p.Run)
	if err != nil {
		return nil, nil
	}
	r, err := b.storer.TestRunByID(ctx, runID)
	if err != nil {
		return nil, err
	}
	tags, err := b.storer.PlaceTags(ctx, runID)
	if err != nil || len(tags) == 0 {
		return nil, err
	}
	t, ok := current(tags)
	id := tagCommand + p.Run + "-" + noTag
	if ok {
		id = tagCommand + p.Run + "-" + t.ID.String()
	}
	if id == r.TagSent {
		return nil, nil
	}
	tag := wire.PlaceTag{Run: p.Run, Place: t.Place, At: t.At}
	if ok {
		tag.Tag = t.ID.String()
	}
	body, err := json.Marshal(tag)
	if err != nil {
		return nil, err
	}
	return []wire.Command{{ID: id, Kind: wire.CommandPlaceTag, Body: body}}, nil
}

// ackTag records s's answer to a place.tag; ok is false when id is no
// place.tag. A refused one is recorded all the same: the walkabout it was
// for has ended, and sending it again would change nothing.
func (b *Business) ackTag(ctx context.Context, s Sentinel, a wire.Ack) (ok bool, err error) {
	rest, isTag := strings.CutPrefix(a.ID, tagCommand)
	if !isTag || len(rest) < 37 {
		return isTag, nil
	}
	runID, err := uuid.Parse(rest[:36])
	if err != nil {
		return true, nil
	}
	if a.Outcome == wire.OutcomeRefused {
		b.log.Info("a sentinel refused a place tag", "sentinel", s.ID.String(), "why", clip(a.Reason, 200))
	}
	if err := b.storer.SetTagSent(ctx, s.ID, runID, a.ID); err != nil {
		return true, fmt.Errorf("recording a sentinel's answer to a place tag: %w", err)
	}
	return true, nil
}

// PlaceSummary is a walkabout's samples in one place: how many, how many
// attached to a network, the signal's spread, the median transmit rate,
// the retries, and the access points and bands it was attached to.
type PlaceSummary struct {
	// Place is "" for the samples before the first tag.
	Place string

	Samples, Associated int

	MinDBm, MedianDBm, MaxDBm int
	MedianTxMbps              float64
	Retries                   int

	BSSIDs []string
	Bands  []string

	// First and Last are the first and last samples' times.
	First, Last time.Time
}

// WalkByPlace sums a walkabout's samples up by place, in the order the
// places were first visited. A sample stamped with an undone tag counts
// for the tag before it.
func WalkByPlace(tags []PlaceTag, samples []TestSample) []PlaceSummary {
	placeOf := map[string]string{"": ""}
	last := ""
	for _, t := range tags {
		if t.UndoneAt.IsZero() {
			last = t.Place
			placeOf[t.ID.String()] = t.Place
			continue
		}
		placeOf[t.ID.String()] = last
	}

	type acc struct {
		sum     PlaceSummary
		signals []int
		tx      []float64
	}
	var (
		order []string
		by    = map[string]*acc{}
	)
	for _, smp := range samples {
		var w wire.WalkSample
		if smp.Type != "sample" || json.Unmarshal(smp.Body, &w) != nil {
			continue
		}
		place := placeOf[w.Tag]
		p := by[place]
		if p == nil {
			p = &acc{sum: PlaceSummary{Place: place, First: smp.At}}
			by[place] = p
			order = append(order, place)
		}
		p.sum.Samples++
		p.sum.Last = smp.At
		if !w.Associated {
			continue
		}
		p.sum.Associated++
		p.sum.Retries += w.Retries
		p.signals = append(p.signals, w.SignalDBm)
		if w.TxMbps > 0 {
			p.tx = append(p.tx, w.TxMbps)
		}
		if w.BSSID != "" && !slices.Contains(p.sum.BSSIDs, w.BSSID) {
			p.sum.BSSIDs = append(p.sum.BSSIDs, w.BSSID)
		}
		if w.Band != "" && !slices.Contains(p.sum.Bands, w.Band) {
			p.sum.Bands = append(p.sum.Bands, w.Band)
		}
	}

	out := make([]PlaceSummary, 0, len(order))
	for _, place := range order {
		p := by[place]
		if n := len(p.signals); n > 0 {
			slices.Sort(p.signals)
			p.sum.MinDBm, p.sum.MaxDBm, p.sum.MedianDBm = p.signals[0], p.signals[n-1], p.signals[n/2]
		}
		if n := len(p.tx); n > 0 {
			slices.Sort(p.tx)
			p.sum.MedianTxMbps = p.tx[n/2]
		}
		slices.Sort(p.sum.Bands)
		out = append(out, p.sum)
	}
	return out
}
