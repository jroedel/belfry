package sentinelbus

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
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
	"github.com/jroedel/belfry/foundation/seal"
)

// Test runs (docs/02, "Test run"): an active test, belonging to the stance
// that runs it, with what the sentinel measured as test items and the
// summary it sends when it is done. A join loop is the first.

// TestRun is one test, and where it is up to.
type TestRun struct {
	ID         uuid.UUID
	SiteID     uuid.UUID
	SentinelID uuid.UUID
	StanceID   uuid.UUID
	Kind       wire.Stance
	Params     jsontext.Value
	StartedAt  time.Time

	// FinishedAt is when the sentinel said it was done, with Summary;
	// zero until then, and for ever when the stance ended before it
	// could say.
	FinishedAt time.Time
	Summary    jsontext.Value

	// TagSent is a walkabout's last place.tag its sentinel answered
	// (walkabout.go).
	TagSent string

	// Stance is the stance that ran it, for who started it, why, and how
	// it ended; read with the run.
	Stance Stance
}

// State is where a run is up to: running, finished, or ended (its stance
// ended without a summary: refused, stopped before it could say, or the
// sentinel restarted).
func (r TestRun) State() string {
	switch {
	case !r.FinishedAt.IsZero():
		return "finished"
	case r.Stance.Live():
		return "running"
	}
	return "ended"
}

// TestSample is one test item: a join of a join loop, or a walkabout's
// sample or scan.
type TestSample struct {
	RunID uuid.UUID
	At    time.Time
	Iface string
	Type  string
	Body  jsontext.Value
}

// Bounds on a join loop (docs/08, "Investigating directly").
const (
	joinsDefault = 10
	gapDefault   = 10
	maxJoins     = 20
	minGap       = 5
	maxGap       = 300

	// A join loop lasts at most 30 minutes when Claude starts it, an hour
	// when a person does (docs/04's 10 to 60 minutes).
	claudeLoopMax = 30 * time.Minute
	personLoopMax = time.Hour

	// joinAllowance is what one join may take on top of the gap: the
	// sentinel gives up on one after 20 seconds.
	joinAllowance = 20 * time.Second

	// claudeLoops is how many join loops Claude may start on one sentinel
	// in claudeWindow; each counts as a switch too.
	claudeLoops = 3

	// maxSamples is the most samples a run's read returns: a join loop
	// has at most 40, and an hour's walkabout 3,600 and 120 scans.
	maxSamples = 4000
)

// JoinLoopRequest is a join loop to start: a network of the site's, as for
// a connect, and up to two settings to join it with.
type JoinLoopRequest struct {
	Network string
	Iface   string
	BSSIDs  []string

	// Settings are one or two ways to join; none joins once, as the
	// network offers. Each needs a distinct name.
	Settings []wire.JoinSetting

	// Joins with each setting, 10 unless given, and Gap seconds between
	// joins, 10 unless given.
	Joins int
	Gap   int

	// For is how long the stance may last: long enough for every join
	// unless given.
	For    time.Duration
	Reason string

	// Approved is set when a person starts it by approving a proposal.
	Approved *Approved
}

// StartJoinLoop starts a join loop on a sentinel, with its test run, as
// actor. The rules are a connect's, setting by setting, and Claude's
// limits besides: at most 3 join loops a sentinel an hour, each counting
// as one of its 20 switches, and 30 minutes.
func (b *Business) StartJoinLoop(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, req JoinLoopRequest) (Stance, TestRun, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	if err := b.claudeMay(ctx, actor, siteID); err != nil {
		return Stance{}, TestRun{}, err
	}

	req.Joins, req.Gap = cmp.Or(req.Joins, joinsDefault), cmp.Or(req.Gap, gapDefault)
	if len(req.Settings) == 0 {
		req.Settings = []wire.JoinSetting{{Name: "as offered"}}
	}
	longest := personLoopMax
	if actor.Kind == auditbus.ActorClaude {
		longest = claudeLoopMax
	}
	switch {
	case len(req.Settings) > 2:
		return Stance{}, TestRun{}, fmt.Errorf("%w: a join loop has one or two settings", ErrInvalid)
	case req.Joins < 1 || req.Joins > maxJoins:
		return Stance{}, TestRun{}, fmt.Errorf("%w: a join loop joins 1 to %d times with each setting", ErrInvalid, maxJoins)
	case req.Gap < minGap || req.Gap > maxGap:
		return Stance{}, TestRun{}, fmt.Errorf("%w: joins are %d to %d seconds apart", ErrInvalid, minGap, maxGap)
	case actor.Kind == auditbus.ActorClaude && strings.TrimSpace(req.Reason) == "":
		return Stance{}, TestRun{}, fmt.Errorf("%w: say why, in reason; the site's admins read it in the audit", ErrInvalid)
	}

	// Each setting is checked as a connect would be, and the password
	// sealed once if any of them needs it.
	needs := false
	names := map[string]bool{}
	for i, set := range req.Settings {
		set.Name = strings.TrimSpace(set.Name)
		if set.Name == "" {
			set.Name = fmt.Sprintf("setting %d", i+1)
		}
		switch {
		case len(set.Name) > 40:
			return Stance{}, TestRun{}, fmt.Errorf("%w: a setting's name is at most 40 characters", ErrInvalid)
		case names[set.Name]:
			return Stance{}, TestRun{}, fmt.Errorf("%w: two settings are called %q; name them apart", ErrInvalid, set.Name)
		}
		names[set.Name] = true
		p, open, err := b.connectParams(ctx, s, wire.ConnectParams{
			Network: req.Network, Iface: req.Iface, BSSIDs: req.BSSIDs,
			Band: set.Band, Security: set.Security, FT: set.FT, PMF: set.PMF, MAC: set.MAC,
		}, req.Approved)
		if err != nil {
			return Stance{}, TestRun{}, err
		}
		req.Network, req.BSSIDs = p.Network, p.BSSIDs
		needs = needs || !open
		req.Settings[i] = set
	}

	estimate := time.Duration(len(req.Settings)*req.Joins) * (time.Duration(req.Gap)*time.Second + joinAllowance)
	if req.For == 0 {
		req.For = min(longest, max(estimate+time.Minute, minStance))
	}
	if req.For < minStance || req.For > longest {
		return Stance{}, TestRun{}, fmt.Errorf("%w: this join loop may last from 1 minute to %v", ErrInvalid, longest)
	}

	sealed, err := b.sealFor(ctx, s, req.Network, needs, req.Approved)
	if err != nil {
		return Stance{}, TestRun{}, err
	}

	run := TestRun{ID: uuid.NewV7(), SiteID: siteID, SentinelID: s.ID, Kind: wire.StanceJoinLoop, StartedAt: now}
	params, err := json.Marshal(wire.JoinLoopParams{
		Network: req.Network, Iface: req.Iface, BSSIDs: req.BSSIDs,
		Settings: req.Settings, Joins: req.Joins, Gap: req.Gap, Run: run.ID.String(),
	})
	if err != nil {
		return Stance{}, TestRun{}, err
	}
	run.Params = params

	guard := b.claudeGuard(actor)
	if guard != nil {
		switches := guard
		guard = func(ctx context.Context, store Storer, now time.Time, s Sentinel, cur *Stance) error {
			if err := switches(ctx, store, now, s, cur); err != nil {
				return err
			}
			n, err := store.CountStancesBy(ctx, s.ID, auditbus.ActorClaude, wire.StanceJoinLoop, now.Add(-claudeWindow))
			switch {
			case err != nil:
				return err
			case n >= claudeLoops:
				return fmt.Errorf("%w: Claude has run %d join loops on %s in the last hour, the most it may; wait, or propose a larger one", ErrRateLimited, n, s.Name)
			}
			return nil
		}
	}

	st, err := b.startStance(ctx, now, actor, s, siteID,
		NewStance{Kind: wire.StanceJoinLoop, Params: params, For: req.For, Sealed: sealed, Reason: req.Reason},
		guard, func(ctx context.Context, tx pgdb.DB, store Storer, st Stance) error {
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

// sealFor seals network's password to s's key, when needed: the one an
// approver typed, or else the one the site saved.
func (b *Business) sealFor(ctx context.Context, s Sentinel, network string, needed bool, approved *Approved) ([]byte, error) {
	if !needed {
		return nil, nil
	}
	key, err := b.storer.LiveKey(ctx, s.ID)
	if err != nil {
		return nil, fmt.Errorf("reading a sentinel's key: %w", err)
	}
	if approved != nil && approved.Password != "" {
		if n := len(approved.Password); n < 8 || n > 128 {
			return nil, fmt.Errorf("%w: a Wi-Fi password is 8 to 128 characters", ErrInvalid)
		}
		return seal.To(key.SealKey, []byte(approved.Password))
	}
	sealed, saved, err := b.connect.Seal(ctx, s.SiteID, network, key.SealKey)
	switch {
	case errors.Is(err, sitebus.ErrNoWiFiKey):
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	case err != nil:
		return nil, err
	case !saved:
		return nil, fmt.Errorf("%w: no password is saved for %q; an admin saves it on the site's Wi-Fi passwords page", ErrInvalid, network)
	}
	return sealed, nil
}

// testFinished records a test.finished event's summary on its run, within
// the batch's transaction.
func (b *Business) testFinished(ctx context.Context, tx pgdb.DB, s Sentinel, item wire.Item) error {
	if item.Type != "test.finished" {
		return nil
	}
	id, err := uuid.Parse(cmp.Or(item.Run, bodyRun(item.Body)))
	if err != nil {
		return nil
	}
	_, err = b.storer.WithTx(tx).FinishTestRun(ctx, s.ID, id, item.At, item.Body)
	return err
}

func bodyRun(body jsontext.Value) string {
	var b struct{ Run string }
	json.Unmarshal(body, &b, json.MatchCaseInsensitiveNames(true))
	return b.Run
}

// TestRuns is a site's test runs, newest first, or one sentinel's, for a
// person who may see the site.
func (b *Business) TestRuns(ctx context.Context, a sitebus.Access, siteID, sentinelID uuid.UUID, limit int) ([]TestRun, error) {
	if !a.CanView(siteID) {
		return nil, sitebus.ErrNotFound
	}
	if limit <= 0 || limit > 200 {
		limit = cmp.Or(min(limit, 200), 50)
	}
	runs, err := b.storer.TestRuns(ctx, siteID, sentinelID, limit)
	if err != nil {
		return nil, fmt.Errorf("reading test runs: %w", err)
	}
	for i := range runs {
		if runs[i].Stance, err = b.storer.StanceByID(ctx, runs[i].StanceID); err != nil {
			return nil, fmt.Errorf("reading a test run's stance: %w", err)
		}
	}
	return runs, nil
}

// TestRun is one of a site's test runs and its samples, oldest first, for
// a person who may see the site.
func (b *Business) TestRun(ctx context.Context, a sitebus.Access, siteID, runID uuid.UUID) (TestRun, []TestSample, error) {
	if !a.CanView(siteID) {
		return TestRun{}, nil, sitebus.ErrNotFound
	}
	r, err := b.storer.TestRunByID(ctx, runID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && r.SiteID != siteID):
		return TestRun{}, nil, sitebus.ErrNotFound
	case err != nil:
		return TestRun{}, nil, fmt.Errorf("reading a test run: %w", err)
	}
	if r.Stance, err = b.storer.StanceByID(ctx, r.StanceID); err != nil {
		return TestRun{}, nil, fmt.Errorf("reading a test run's stance: %w", err)
	}
	samples, err := b.storer.TestSamples(ctx, r.ID, r.StartedAt.Add(-time.Minute), maxSamples)
	if err != nil {
		return TestRun{}, nil, fmt.Errorf("reading a test run's samples: %w", err)
	}
	slices.SortStableFunc(samples, func(x, y TestSample) int { return x.At.Compare(y.At) })
	return r, samples, nil
}
