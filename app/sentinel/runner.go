package sentinel

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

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

	// commandsEvery is how often a sentinel on the fallback path asks for
	// commands, rather than holding a long poll open (docs/05, "Reaching
	// belfry"). Without a tailnet, that is every sentinel.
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

	// CommandsEvery is how often belfry is asked for commands; a minute
	// unless set.
	CommandsEvery time.Duration

	mu sync.Mutex // guards ID.Settings once Run has started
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
	fixed := r.Every > 0
	if !fixed {
		r.Every = batchEvery(r.ID.Settings)
	}
	if r.CommandsEvery <= 0 {
		r.CommandsEvery = commandsEvery
	}

	if err := r.Client.SyncClock(ctx); err != nil {
		r.Log.Warn("belfry's clock could not be read; using this one", "err", err)
	}

	nudge := make(chan struct{}, 1)

	var wg sync.WaitGroup
	for _, src := range r.Sources {
		wg.Go(func() {
			err := src.Run(ctx, func(item wire.Item) {
				if item.At.IsZero() {
					item.At = r.Client.Now().UTC()
				}
				if _, err := r.Outbox.Add(ctx, item); err != nil && ctx.Err() == nil {
					r.Log.Error("an item could not be queued", "source", src.Name(), "err", err)
					return
				}
				if item.Kind == wire.KindEvent.String() {
					select {
					case nudge <- struct{}{}:
					default:
					}
				}
			})
			if err != nil && ctx.Err() == nil {
				r.Log.Error("a source stopped", "source", src.Name(), "err", err)
			}
		})
	}

	changed := make(chan struct{}, 1)
	wg.Go(func() { r.obey(ctx, changed) })

	r.send(ctx)

	tick := time.NewTicker(r.Every)
	defer tick.Stop()

	var soon <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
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

		ans, err := r.Client.Batch(ctx, wire.Batch{
			Protocol:      wire.Protocol,
			Sentinel:      r.ID.Sentinel,
			Version:       r.Version,
			ClockOffsetMS: r.Client.OffsetMS(),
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

		if len(items) < batchItems {
			return
		}
	}
}

func (r *Runner) logRefusal(err error, items int) {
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
