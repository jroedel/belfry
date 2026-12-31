package sentinel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/business/stores/lite/outbox"
	"github.com/jroedel/belfry/business/wire"
)

// docs/05, "Working offline", and the batch sizes that keep a backlog under
// belfry's limits.
const (
	keepFor   = 7 * 24 * time.Hour
	keepBytes = 500 << 20

	batchItems = 500
	batchBytes = 512 << 10

	// hurry is how soon a batch follows an event, rather than waiting for
	// the minute: long enough to gather the events that come together, like
	// a disconnect's log lines.
	hurry = 2 * time.Second

	// commandsEvery is how often a sentinel asks for commands while its
	// long poll fails: the fallback path's minute (docs/05, "Reaching
	// belfry").
	commandsEvery = time.Minute
)

// Source is something that reports: the fixture replay now, and the real
// interfaces' readers as they arrive. Run reports through emit until ctx
// ends, and returns nil then.
type Source interface {
	Name() string
	Run(ctx context.Context, emit func(wire.Item)) error
}

// Runner is a running sentinel.
type Runner struct {
	Log     *slog.Logger
	Client  *Client
	Outbox  *outbox.Outbox
	Sources []Source
	Version string
	ID      Identity

	// Dir is the state directory, where a new identity is saved when
	// belfry sends new settings. Empty keeps them in memory only.
	Dir string

	// Every is how often a batch is sent when nothing hurries it, from the
	// site's settings unless set.
	Every time.Duration

	// CommandsWait is how long belfry may hold a request for commands
	// open, in seconds: wire.MaxWait unless set. CommandsEvery is how
	// often it is asked while that fails, a minute unless set (commands.go).
	CommandsWait  int
	CommandsEvery time.Duration

	// Stances are the active stances this sentinel can run, by kind; one
	// it has no runner for is refused (stance.go). OfflineLimit is how
	// long a stance outlasts losing belfry, 10 minutes unless set.
	Stances      map[wire.Stance]StanceRunner
	OfflineLimit time.Duration

	// CheckNow and ScanNow are rung by check.now and scan.now, for the
	// probers and the scanner listening to them; a sentinel without one
	// refuses the command (commands.go).
	CheckNow, ScanNow *Bell

	// Probing is the probers running, whose failing targets go in every
	// batch; nil for a sentinel that probes nothing.
	Probing *Probing

	// LED is the light the runner shows its state on (led.go); nil for a
	// box without one.
	LED Light

	stanceMu    sync.Mutex
	active      *running
	stanceEmit  func(wire.Item)
	lastContact atomic.Int64

	mu sync.Mutex // guards ID.Settings once Run has started

	// stop ends Run with a Stopped as its cause.
	stop context.CancelCauseFunc

	// Updates is self-update; nil for a sentinel that doesn't update
	// itself (update.go).
	Updates *Updates

	updateNow chan struct{}
	healthy   atomic.Bool
	refreshed atomic.Bool

	// caps is what the interfaces can do, and capsSent whether belfry has
	// had it (SetCapabilities); both under mu.
	caps     []wire.Capability
	capsSent bool

	// uninstalling is set once belfry has asked for an uninstall, so a
	// retirement answered before the acknowledgement got through still
	// ends in one.
	uninstalling atomic.Bool
}

// Stopped is how Run ends when the sentinel has asked its root helper to
// stop or remove it: the service then exits with service.ExitStopped, so
// systemd doesn't start it again meanwhile.
type Stopped struct{ Request service.Request }

func (s Stopped) Error() string {
	return fmt.Sprintf("asked the helper to %s this sentinel", s.Request)
}

// halt asks the helper for req and ends Run. A sentinel run by hand has no
// helper; the request is written all the same, and it just exits.
func (r *Runner) halt(req service.Request, why string) {
	r.Log.Warn(why, "request", req.String())
	if r.Dir != "" {
		if err := service.Ask(r.Dir, req); err != nil {
			r.Log.Error("the request to the helper could not be written; stopping anyway", "err", err)
		}
	}
	r.stop(Stopped{Request: req})
}

// retired stops the sentinel if err is belfry saying it was retired, and
// reports whether it was.
func (r *Runner) retired(err error) bool {
	if !Retired(err) {
		return false
	}
	if r.uninstalling.Load() {
		r.halt(service.RequestUninstall, "belfry has retired this sentinel, as its uninstall asked; it removes itself now")
		return true
	}
	r.halt(service.RequestDisable, "belfry says this sentinel was retired: it stops here and won't start at boot. "+
		"To use it again, enrol it with a new code; to remove it, run sudo "+service.Bin+" uninstall")
	return true
}

// Settings is the site's settings as the sentinel has them now.
func (r *Runner) Settings() wire.Settings {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ID.Settings
}

// Run runs the sentinel until ctx ends: every source, and the sender. A
// source that fails is logged and the rest go on; the sentinel keeps
// sending heartbeats whatever its sources do, so belfry can tell a broken
// source from a dead box.
func (r *Runner) Run(ctx context.Context) error {
	ctx, r.stop = context.WithCancelCause(ctx)
	defer r.stop(nil)

	fixed := r.Every > 0
	if !fixed {
		r.Every = batchEvery(r.ID.Settings)
	}
	if r.CommandsEvery <= 0 {
		r.CommandsEvery = commandsEvery
	}
	if r.CommandsWait <= 0 {
		r.CommandsWait = wire.MaxWait
	}

	if err := r.Client.SyncClock(ctx); err != nil {
		r.Log.Warn("belfry's clock could not be read; using this one", "err", err)
	}

	nudge := make(chan struct{}, 1)
	emitter := func(source string) func(wire.Item) {
		return func(item wire.Item) {
			if item.At.IsZero() {
				item.At = r.Client.Now().UTC()
			}
			// A stance's last events are queued as the sentinel stops,
			// so they don't use the ending ctx.
			if _, err := r.Outbox.Add(context.WithoutCancel(ctx), item); err != nil {
				r.Log.Error("an item could not be queued", "source", source, "err", err)
				return
			}
			// An event, and anything an active stance reports, goes soon:
			// a stance's results are wanted at once (docs/05, "Commands").
			if item.Kind == wire.KindEvent.String() || (item.Stance != "" && item.Stance != wire.StancePassive.String()) {
				select {
				case nudge <- struct{}{}:
				default:
				}
			}
		}
	}

	r.stanceEmit = emitter("stance")
	r.contact()
	r.revertLeftover()
	if r.Updates != nil && r.Updates.Busy == nil {
		r.Updates.Busy = r.StanceActive
	}

	var wg sync.WaitGroup
	wg.Go(func() { r.watchOffline(ctx) })
	if r.LED != nil {
		wg.Go(func() { r.lightLED(ctx) })
	}
	for _, src := range r.Sources {
		wg.Go(func() {
			err := src.Run(ctx, emitter(src.Name()))
			if err != nil && ctx.Err() == nil {
				r.Log.Error("a source stopped", "source", src.Name(), "err", err)
			}
		})
	}

	changed := make(chan struct{}, 1)
	r.updateNow = make(chan struct{}, 1)
	wg.Go(func() { r.obey(ctx, changed) })
	if r.Updates != nil {
		r.reportUpdate(ctx)
		wg.Go(func() { r.updateLoop(ctx) })
	}

	r.send(ctx)

	tick := time.NewTicker(r.Every)
	defer tick.Stop()

	var soon <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			r.waitStance()
			if st, ok := errors.AsType[Stopped](context.Cause(ctx)); ok {
				return st
			}
			return nil
		case <-nudge:
			if soon == nil {
				soon = time.After(hurry)
			}
		case <-soon:
			soon = nil
			r.send(ctx)
		case <-tick.C:
			r.send(ctx)
			r.prune(ctx)
		case <-changed:
			if !fixed {
				tick.Reset(batchEvery(r.Settings()))
			}
		}
	}
}

// batchEvery is how often settings say to send, a minute when they don't.
func batchEvery(s wire.Settings) time.Duration {
	if s.BatchSeconds <= 0 {
		return time.Minute
	}
	return time.Duration(s.BatchSeconds) * time.Second
}

// send sends the outbox in batches until it is empty or belfry can't be
// reached, and at least one batch, which is the heartbeat.
func (r *Runner) send(ctx context.Context) {
	for {
		items, err := r.Outbox.Pending(ctx, batchItems, batchBytes)
		if err != nil {
			r.Log.Error("the outbox could not be read", "err", err)
			return
		}

		caps := r.unsentCapabilities()
		ans, err := r.Client.Batch(ctx, wire.Batch{
			Protocol:      wire.Protocol,
			Sentinel:      r.ID.Sentinel,
			Version:       r.Version,
			ClockOffsetMS: r.Client.OffsetMS(),
			Capabilities:  caps,
			Stance:        r.currentStance(),
			Failing:       r.Probing.Failing(r.Client.Now()),
			Items:         items,
		})
		if err != nil {
			if ctx.Err() == nil {
				r.logRefusal(err, len(items))
			}
			return
		}

		if err := r.Outbox.Ack(ctx, ans.Stored); err != nil {
			r.Log.Error("the outbox could not be trimmed", "err", err)
			return
		}
		r.markHealthy()
		r.contact()
		r.capabilitiesSent(caps)

		if len(items) < batchItems {
			return
		}
	}
}

// SetCapabilities is what the interfaces can do now; the next batch takes
// it to belfry.
func (r *Runner) SetCapabilities(caps []wire.Capability) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.caps, r.capsSent = caps, false
}

// unsentCapabilities is what belfry hasn't had yet, nil when it has.
func (r *Runner) unsentCapabilities() []wire.Capability {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capsSent || r.caps == nil {
		return nil
	}
	return r.caps
}

// capabilitiesSent records that belfry has caps, unless they changed
// while the batch was on its way.
func (r *Runner) capabilitiesSent(caps []wire.Capability) {
	if caps == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.EqualFunc(r.caps, caps, sameCapability) {
		r.capsSent = true
	}
}

func (r *Runner) logRefusal(err error, items int) {
	if r.retired(err) {
		return
	}
	if pe, ok := errors.AsType[*ProtocolError](err); ok {
		r.Log.Error("belfry refused a batch", "status", pe.Status, "said", pe.Message, "items", items)
		return
	}
	r.Log.Warn("belfry is out of reach; the outbox keeps everything", "items", items, "err", err)
}

func (r *Runner) prune(ctx context.Context) {
	dropped, err := r.Outbox.Prune(ctx, time.Now(), keepFor, keepBytes)
	switch {
	case err != nil:
		r.Log.Error("the outbox could not be pruned", "err", err)
	case dropped > 0:
		r.Log.Warn("the outbox was full or old; the oldest items were dropped", "dropped", dropped)
	}
}
