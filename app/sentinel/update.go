package sentinel

import (
	"context"
	"encoding/json/v2"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/selfupdate"
)

// Self-update, the service's half (docs/11, "Sentinels update themselves").
// Every six hours or so, and at once on update.check, the service asks
// GitHub for a newer release, stages and verifies it in its update folder,
// and asks the root helper to install it (app/sentinel/service, update.go).
// The helper restarts it into the new version, which proves itself by
// writing the healthy marker once belfry has acknowledged a batch; at its
// next start the service tells belfry how the update ended.

// Updates is what the runner needs to update itself. A runner without one
// doesn't: a development build, or one run by hand.
type Updates struct {
	Checker *selfupdate.Checker

	// Busy reports whether the sentinel is doing something an update must
	// not interrupt: an active stance or an SSH session (docs/11, step 1).
	// Nil is never busy, which is true until stances exist.
	Busy func() bool

	// Last is how the last update ended, as the helper left it;
	// service.LastOutcome outside tests.
	Last func() (service.Outcome, bool)

	// OnProbation reports whether an update is installed and not yet kept;
	// service.OnProbation outside tests. Nil never is.
	OnProbation func() bool

	// First is the wait before the first check, Every the wait between
	// checks, plus up to Jitter more so a site's sentinels don't all
	// update together. 10 minutes, 6 hours and 1 hour when zero.
	First, Every, Jitter time.Duration
}

// updateDir is the runner's staging folder: service.UpdateDir for the
// installed service.
func (r *Runner) updateDir() string { return filepath.Join(r.Dir, filepath.Base(service.UpdateDir)) }

func (r *Runner) updateLoop(ctx context.Context) {
	u := r.Updates
	first, every, jitter := u.First, u.Every, u.Jitter
	if first <= 0 {
		first = 10 * time.Minute
	}
	if every <= 0 {
		every = 6 * time.Hour
	}
	if jitter <= 0 {
		jitter = time.Hour
	}

	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-r.updateNow:
		}
		r.checkUpdate(ctx)
		timer.Reset(every + rand.N(jitter))
	}
}

// checkUpdate looks for a newer release and, if there is one, stages it
// and asks the helper to install it.
func (r *Runner) checkUpdate(ctx context.Context) {
	u := r.Updates
	if u.Busy != nil && u.Busy() {
		r.Log.Info("an update check waits: the sentinel is busy")
		return
	}
	r.askRefresh()

	rel, ok, err := u.Checker.Latest(ctx)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			r.Log.Warn("checking for an update failed; the next check tries again", "err", err)
		}
		return
	case !ok:
		r.Log.Debug("no update to install")
		return
	}
	if hold := r.Settings().UpdateHold; hold != "" && selfupdate.Newer(hold, rel.Version) {
		r.Log.Info("an update waits: the site holds its sentinels at an earlier version", "version", rel.Version, "hold", hold)
		return
	}

	if err := u.Checker.Stage(ctx, rel, r.updateDir()); err != nil {
		if ctx.Err() == nil {
			r.Log.Warn("an update could not be fetched or didn't pass its checks; nothing changed", "version", rel.Version, "err", err)
		}
		return
	}
	if err := service.Ask(r.Dir, service.RequestUpdate); err != nil {
		r.Log.Error("an update is staged, but the helper couldn't be asked to install it", "version", rel.Version, "err", err)
		return
	}
	r.Log.Info("an update is verified and staged; the helper installs it and restarts this sentinel", "version", rel.Version)
}

// askRefresh asks the helper, once per run, to bring the units up to what
// this binary writes (service.RefreshUnits): an update replaces only the
// binary, and a later version may write its unit differently. The helper
// restarts the service only if its unit changed, so the run after that
// asks again and nothing happens.
//
// It is asked at the first update check, ten minutes after the start and
// so well after a new version's probation, and never while the sentinel is
// busy, since a changed unit restarts it. While an update is still on
// probation it waits for the next check: the helper would refuse.
func (r *Runner) askRefresh() {
	u := r.Updates
	if r.refreshed.Load() || (u.OnProbation != nil && u.OnProbation()) {
		return
	}
	if err := service.Ask(r.Dir, service.RequestRefresh); err != nil {
		r.Log.Warn("the helper couldn't be asked to bring the units up to date; the next run asks again", "err", err)
		return
	}
	r.refreshed.Store(true)
}

// markHealthy writes the healthy marker, once per run, when belfry has
// acknowledged a batch: what keeps a new version through its probation.
func (r *Runner) markHealthy() {
	if r.Dir == "" || !r.healthy.CompareAndSwap(false, true) {
		return
	}
	err := os.MkdirAll(r.updateDir(), 0o700)
	if err == nil {
		err = os.WriteFile(filepath.Join(r.updateDir(), filepath.Base(service.HealthyFile)), nil, 0o600)
	}
	if err != nil {
		r.Log.Warn("the healthy marker couldn't be written; an update in probation would be rolled back", "err", err)
	}
}

// reportedFile remembers which outcome the runner has told belfry about,
// by its time, so each is reported once.
const reportedFile = "reported"

// reportUpdate tells belfry how the last update ended, once:
// sentinel.updated or sentinel.update_rolled_back, with the versions.
func (r *Runner) reportUpdate(ctx context.Context) {
	if r.Updates == nil || r.Updates.Last == nil || r.Dir == "" {
		return
	}
	out, ok := r.Updates.Last()
	if !ok {
		return
	}
	marker := filepath.Join(r.updateDir(), reportedFile)
	stamp := out.At.UTC().Format(time.RFC3339Nano)
	if b, err := os.ReadFile(marker); err == nil && string(b) == stamp {
		return
	}

	kind := "sentinel.updated"
	if out.Result == "rolled_back" {
		kind = "sentinel.update_rolled_back"
	}
	body, _ := json.Marshal(map[string]string{"from": out.From, "to": out.To})
	if _, err := r.Outbox.Add(ctx, wire.Item{Kind: wire.KindEvent.String(), At: out.At, Type: kind, Body: body}); err != nil {
		r.Log.Error("how the last update ended couldn't be queued", "err", err)
		return
	}
	os.MkdirAll(r.updateDir(), 0o700)
	if err := os.WriteFile(marker, []byte(stamp), 0o600); err != nil {
		r.Log.Warn("couldn't remember reporting the last update; belfry may hear of it twice", "err", err)
	}
	r.Log.Info("the last update", "result", out.Result, "from", out.From, "to", out.To)
}

// askUpdateCheck is update.check: look now, rather than at the next check.
func (r *Runner) askUpdateCheck(ack wire.Ack) wire.Ack {
	if r.Updates == nil {
		return refuse(ack, "this sentinel doesn't update itself: it is a development build, or isn't the installed service")
	}
	select {
	case r.updateNow <- struct{}{}:
	default:
	}
	return ack
}
