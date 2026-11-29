package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Active stances, the sentinel's side (docs/04, "Stances"). One runs at a
// time. Each ends by itself: at its Until, when it finishes, or when the
// sentinel has lost belfry for longer than the offline limit. A new
// stance.set replaces the one running without passing through passive.
//
// What runs is in memory, and its id and end are also kept in a file in
// the state directory. A sentinel that restarts mid-stance can't pick it up
// again (a password, for one, lived only in memory), so the file is only
// there to say, after the restart, that the stance ended: it is reverted,
// and belfry hears so.

// StanceRunner runs one kind of active stance.
type StanceRunner interface {
	// Run runs the stance until ctx ends or the stance is done, reporting
	// through emit. It returns nil when it finished by itself, and an
	// error when it couldn't go on; either ends the stance.
	Run(ctx context.Context, set wire.StanceSet, emit func(wire.Item)) error
}

// stanceChecker is a StanceRunner that can refuse a stance's parameters
// before the stance is accepted, rather than end it at once.
type stanceChecker interface {
	Check(set wire.StanceSet) error
}

// placeTagger is a StanceRunner that takes place tags: a walkabout.
type placeTagger interface {
	Tag(t wire.PlaceTag)
}

// placeTag hands t to the walkabout it is for, and says why not when no
// such walkabout runs ("" when it was handed over).
func (r *Runner) placeTag(t wire.PlaceTag) string {
	r.stanceMu.Lock()
	active := r.active
	r.stanceMu.Unlock()
	tagger, ok := r.Stances[wire.StanceWalkabout].(placeTagger)
	if active == nil || active.set.Stance != wire.StanceWalkabout || !ok {
		return "no walkabout runs here now"
	}
	var p wire.WalkaboutParams
	if json.Unmarshal(active.set.Params, &p) != nil || p.Run != t.Run {
		return "the walkabout running here is another one"
	}
	tagger.Tag(t)
	return ""
}

// stanceFile keeps the running stance's id and end across a restart.
const stanceFile = "stance.json"

// offlineLimit is how long an active stance outlasts losing belfry before
// the sentinel reverts it (docs/04): 10 minutes unless a stance says less.
const offlineLimit = 10 * time.Minute

// Why a stance's context ended, when the sentinel ended it.
var (
	errStanceStopped  = errors.New("stopped")
	errStanceReplaced = errors.New("replaced")
	errStanceTimer    = errors.New("timer")
	errStanceOffline  = errors.New("offline")
)

// running is the stance that runs now, and how long it outlasts losing
// belfry.
type running struct {
	set    wire.StanceSet
	limit  time.Duration
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// allOfflineLimit is a path: all connect's offline limit: everything goes
// over the new connection, so losing belfry means losing it (docs/04).
const allOfflineLimit = 2 * time.Minute

// stanceLimit is set's own offline limit, 0 for the sentinel's.
func stanceLimit(set wire.StanceSet) time.Duration {
	var p wire.ConnectParams
	if set.Stance == wire.StanceConnect && json.Unmarshal(set.Params, &p) == nil && p.Path == "all" {
		return allOfflineLimit
	}
	return 0
}

// StanceActive reports whether an active stance runs, which an update
// waits for (docs/11).
func (r *Runner) StanceActive() bool {
	r.stanceMu.Lock()
	defer r.stanceMu.Unlock()
	return r.active != nil
}

// currentStance is what a batch reports: the running stance, nil when
// passive.
func (r *Runner) currentStance() *wire.CurrentStance {
	r.stanceMu.Lock()
	defer r.stanceMu.Unlock()
	if r.active == nil {
		return nil
	}
	return &wire.CurrentStance{ID: r.active.set.ID, Stance: r.active.set.Stance, Until: r.active.set.Until}
}

// startStance starts set, replacing any stance that runs, and returns why
// it can't when it can't ("" when it started). The same stance asked for
// again (belfry sends a command until it hears back) is already running.
func (r *Runner) startStance(ctx context.Context, set wire.StanceSet) string {
	runner, ok := r.Stances[set.Stance]
	switch {
	case set.ID == "":
		return "the stance has no id"
	case !set.Stance.Known() || set.Stance == wire.StancePassive:
		return fmt.Sprintf("this sentinel version (%s) doesn't know the stance %q; update it", r.Version, set.Stance.String())
	case !ok:
		return fmt.Sprintf("this sentinel can't run %s here", set.Stance.String())
	case !set.Until.After(r.Client.Now()):
		return "its end has passed already"
	}
	if c, ok := runner.(stanceChecker); ok {
		if err := c.Check(set); err != nil {
			return err.Error()
		}
	}

	r.stanceMu.Lock()
	if r.active != nil && r.active.set.ID == set.ID {
		r.stanceMu.Unlock()
		return ""
	}
	r.stanceMu.Unlock()
	r.endStance(errStanceReplaced)

	sctx, cancel := context.WithCancelCause(ctx)
	sctx, stopTimer := context.WithDeadlineCause(sctx, set.Until, errStanceTimer)
	run := &running{set: set, limit: stanceLimit(set), cancel: cancel, done: make(chan struct{})}

	r.stanceMu.Lock()
	r.active = run
	r.stanceMu.Unlock()
	r.contact()
	r.keepStance(set)

	emit := r.stanceEmit
	emit(stanceEvent("stance.started", set, map[string]any{"until": set.Until}))
	r.Log.Info("a stance started", "stance", set.Stance.String(), "until", set.Until)

	go func() {
		defer close(run.done)
		defer stopTimer()
		err := runner.Run(sctx, set, emit)

		if ctx.Err() != nil {
			// The sentinel itself is stopping: the file stays, and the
			// restart says the stance ended.
			r.forget(run, false)
			return
		}

		cause := context.Cause(sctx)
		switch {
		case errors.Is(cause, errStanceStopped), errors.Is(cause, errStanceReplaced):
			emit(stanceEvent("stance.ended", set, map[string]any{"why": "stopped"}))
		case errors.Is(cause, errStanceTimer):
			emit(stanceEvent("stance.reverted", set, map[string]any{"why": "timer"}))
		case errors.Is(cause, errStanceOffline):
			emit(stanceEvent("stance.reverted", set, map[string]any{"why": "offline"}))
		case errors.Is(err, errUnreachable):
			emit(stanceEvent("stance.reverted", set, map[string]any{"why": "unreachable"}))
		case err != nil:
			emit(stanceEvent("stance.ended", set, map[string]any{"why": "finished", "error": err.Error()}))
		default:
			emit(stanceEvent("stance.ended", set, map[string]any{"why": "finished"}))
		}
		cancel(nil)
		r.forget(run, true)
		r.Log.Info("a stance ended; the sentinel is passive", "stance", set.Stance.String(), "why", fmt.Sprint(cause))
	}()
	return ""
}

// stopStance ends the stance id if it runs, and waits for it to end.
func (r *Runner) stopStance(id string) {
	r.stanceMu.Lock()
	run := r.active
	r.stanceMu.Unlock()
	if run == nil || run.set.ID != id {
		return
	}
	run.cancel(errStanceStopped)
	<-run.done
}

// endStance ends whatever stance runs, for why, and waits for it to end.
func (r *Runner) endStance(why error) {
	r.stanceMu.Lock()
	run := r.active
	r.stanceMu.Unlock()
	if run == nil {
		return
	}
	run.cancel(why)
	<-run.done
}

// waitStance waits for the running stance, if any, to end; Run calls it
// as the sentinel stops, after ctx has ended the stance.
func (r *Runner) waitStance() {
	r.stanceMu.Lock()
	run := r.active
	r.stanceMu.Unlock()
	if run != nil {
		<-run.done
	}
}

// forget clears run, if it is still the one running, and with removeFile
// its file too; without, the file outlasts the sentinel to say, after a
// restart, that the stance ended.
func (r *Runner) forget(run *running, removeFile bool) {
	r.stanceMu.Lock()
	if r.active == run {
		r.active = nil
	}
	r.stanceMu.Unlock()
	if removeFile && r.Dir != "" {
		if err := os.Remove(filepath.Join(r.Dir, stanceFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.Log.Warn("the stance's file couldn't be removed", "err", err)
		}
	}
}

// keepStance writes the running stance's id and end, so a restart can say
// it ended.
func (r *Runner) keepStance(set wire.StanceSet) {
	if r.Dir == "" {
		return
	}
	b, _ := json.Marshal(wire.CurrentStance{ID: set.ID, Stance: set.Stance, Until: set.Until})
	tmp := filepath.Join(r.Dir, stanceFile+".new")
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, filepath.Join(r.Dir, stanceFile))
	}
	if err != nil {
		r.Log.Warn("the stance's end couldn't be kept; a restart won't say it ended", "err", err)
	}
}

// revertLeftover says that a stance running when the sentinel last stopped
// has ended: "timer" if its end has passed, "restarted" if not.
func (r *Runner) revertLeftover() {
	if r.Dir == "" {
		return
	}
	path := filepath.Join(r.Dir, stanceFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var st wire.CurrentStance
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err == nil && st.ID != "" {
		why := "restarted"
		if !st.Until.After(r.Client.Now()) {
			why = "timer"
		}
		set := wire.StanceSet{ID: st.ID, Stance: st.Stance, Until: st.Until}
		r.stanceEmit(stanceEvent("stance.reverted", set, map[string]any{"why": why}))
		r.Log.Info("a stance running before the restart is over; the sentinel is passive", "stance", st.Stance.String(), "why", why)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.Log.Warn("the stance's file couldn't be removed", "err", err)
	}
}

// contact records that belfry answered just now.
func (r *Runner) contact() { r.lastContact.Store(time.Now().UnixNano()) }

// LastContact is when belfry last answered.
func (r *Runner) LastContact() time.Time { return time.Unix(0, r.lastContact.Load()) }

// watchOffline reverts the running stance once belfry hasn't answered for
// longer than the offline limit, until ctx ends.
func (r *Runner) watchOffline(ctx context.Context) {
	limit := r.OfflineLimit
	if limit <= 0 {
		limit = offlineLimit
	}
	tick := time.NewTicker(min(limit/10, 10*time.Second))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		r.stanceMu.Lock()
		run := r.active
		r.stanceMu.Unlock()
		if run == nil {
			continue
		}
		cur := limit
		if run.limit > 0 {
			cur = min(cur, run.limit)
		}
		if time.Since(time.Unix(0, r.lastContact.Load())) <= cur {
			continue
		}
		r.Log.Warn("belfry has been out of reach too long; the stance reverts", "limit", cur)
		r.endStance(errStanceOffline)
	}
}

// stanceEvent is a stance.* event about set, with fields added to its id
// and stance.
func stanceEvent(typ string, set wire.StanceSet, fields map[string]any) wire.Item {
	body := map[string]any{"id": set.ID, "stance": set.Stance.String()}
	maps.Copy(body, fields)
	b, _ := json.Marshal(body)
	return wire.Item{Kind: wire.KindEvent.String(), Type: typ, Body: b}
}
