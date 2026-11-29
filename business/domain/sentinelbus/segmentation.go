package sentinelbus

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Segmentation (docs/04, "Segmentation on a trunk port"): a sentinel on a
// trunk port brings each VLAN the site declares on it up in turn, and
// tries from inside it what must and must not be reachable. The VLANs and
// their targets come from the current declared state (ConnectSources'
// VLANs), so a run checks what the admins approved and nothing else.
// belfry judges the results against the declared state once the run sums
// up (OnSegmented).

// Bounds on a segmentation run (docs/04: 5 to 20 minutes).
const (
	segMin = 5 * time.Minute
	segMax = 20 * time.Minute

	// A VLAN's DHCP takes at most 20 seconds and a try 5; the run's
	// estimate adds a minute for the rest.
	segPerVLAN   = 25 * time.Second
	segPerTarget = 6 * time.Second
)

// SegmentationRequest is a segmentation run to start.
type SegmentationRequest struct {
	// Iface is the trunk; empty, the one the declared state has VLANs on.
	Iface string

	// For is how long the stance may last: 5 to 20 minutes, as long as its
	// VLANs need unless given.
	For    time.Duration
	Reason string

	// Approved is set when a person starts it by approving a proposal.
	// Claude can't start one otherwise.
	Approved *Approved
}

// StartSegmentation starts a segmentation run on a sentinel, with its test
// run, as actor: one of the site's admins.
func (b *Business) StartSegmentation(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, req SegmentationRequest) (Stance, TestRun, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	if actor.Kind == auditbus.ActorClaude && req.Approved == nil {
		return Stance{}, TestRun{}, fmt.Errorf("%w: segmentation brings the site's VLANs up from inside; propose it with propose_stance", sitebus.ErrForbidden)
	}
	if b.connect.VLANs == nil {
		return Stance{}, TestRun{}, fmt.Errorf("%w: this belfry can't read declared VLANs", ErrInvalid)
	}
	trunks, err := b.connect.VLANs(ctx, siteID, s.ID)
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	names := slices.Sorted(maps.Keys(trunks))
	switch {
	case len(trunks) == 0:
		return Stance{}, TestRun{}, fmt.Errorf("%w: the declared state names no VLANs on %s's trunk ports; declare them first", ErrInvalid, s.Name)
	case req.Iface == "" && len(trunks) > 1:
		return Stance{}, TestRun{}, fmt.Errorf("%w: name the trunk to test: %s", ErrInvalid, strings.Join(names, " or "))
	case req.Iface == "":
		req.Iface = names[0]
	case trunks[req.Iface] == nil:
		return Stance{}, TestRun{}, fmt.Errorf("%w: the declared state names no VLANs on %s's %s; it has them on %s", ErrInvalid, s.Name, req.Iface, strings.Join(names, ", "))
	}
	if len(s.Capabilities) > 0 && !slices.ContainsFunc(s.Capabilities, func(c wire.Capability) bool { return c.Iface == req.Iface && c.VLAN }) {
		return Stance{}, TestRun{}, fmt.Errorf("%w: %s reports that %s can't carry VLANs", ErrInvalid, s.Name, req.Iface)
	}

	vlans := trunks[req.Iface]
	estimate := time.Minute
	for _, v := range vlans {
		estimate += segPerVLAN + time.Duration(len(v.Must)+len(v.MustNot))*segPerTarget
	}
	if req.For == 0 {
		req.For = min(segMax, max(segMin, estimate))
	}
	if req.For < segMin || req.For > segMax {
		return Stance{}, TestRun{}, fmt.Errorf("%w: a segmentation run lasts 5 to 20 minutes", ErrInvalid)
	}

	run := TestRun{ID: uuid.NewV7(), SiteID: siteID, SentinelID: s.ID, Kind: wire.StanceSegmentation, StartedAt: now}
	params, err := json.Marshal(wire.SegmentationParams{Iface: req.Iface, VLANs: vlans, Run: run.ID.String()})
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	run.Params = params

	st, err := b.startStance(ctx, now, actor, s, siteID,
		NewStance{Kind: wire.StanceSegmentation, Params: params, For: req.For, Reason: req.Reason},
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

// Segmented is a finished segmentation run, for whoever judges it.
type Segmented struct {
	SiteID, SentinelID, RunID uuid.UUID
	Iface                     string
	At                        time.Time
	Results                   []wire.SegVLANResult
}

// OnSegmented adds fn to what is told of each segmentation run that sums
// up, after its batch is stored; once, while wiring.
func (b *Business) OnSegmented(fn func(ctx context.Context, s Segmented)) {
	b.onSegmented = append(b.onSegmented, fn)
}

// heardSegmentations tells onSegmented of each segmentation run batch
// finished. Judging it is belfry's own act, after the batch, so a failure
// there loses no report; a summary sent again is judged again, to the
// same end.
func (b *Business) heardSegmentations(ctx context.Context, s Sentinel, batch wire.Batch) {
	if len(b.onSegmented) == 0 {
		return
	}
	for _, it := range batch.Items {
		if it.Kind != wire.KindEvent.String() || it.Type != "test.finished" {
			continue
		}
		id, err := uuid.Parse(cmp.Or(it.Run, bodyRun(it.Body)))
		if err != nil {
			continue
		}
		r, err := b.storer.TestRunByID(ctx, id)
		if err != nil || r.SentinelID != s.ID || r.Kind != wire.StanceSegmentation {
			continue
		}
		samples, err := b.storer.TestSamples(ctx, r.ID, r.StartedAt.Add(-time.Minute), maxSamples)
		if err != nil {
			b.log.Error("reading a segmentation run's results", "run", r.ID.String(), "err", err)
			continue
		}
		var p wire.SegmentationParams
		json.Unmarshal(r.Params, &p)
		seg := Segmented{SiteID: r.SiteID, SentinelID: s.ID, RunID: r.ID, Iface: p.Iface, At: it.At}
		for _, smp := range samples {
			var v wire.SegVLANResult
			if smp.Type == "vlan" && json.Unmarshal(smp.Body, &v) == nil {
				seg.Results = append(seg.Results, v)
			}
		}
		for _, fn := range b.onSegmented {
			fn(ctx, seg)
		}
	}
}
