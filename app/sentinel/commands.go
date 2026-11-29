package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/business/wire"
)

// obey asks belfry for commands at once and then every CommandsEvery until
// ctx ends, does them, and answers each. changed hears when the settings
// change.
//
// It asks with wait=0. Over the tailnet it will hold a long poll open
// instead; on the fallback path, which is the only one until there is a
// tailnet, docs/05 has it ask once a minute.
func (r *Runner) obey(ctx context.Context, changed chan<- struct{}) {
	tick := time.NewTicker(r.CommandsEvery)
	defer tick.Stop()

	for {
		r.checkCommands(ctx, changed)

		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (r *Runner) checkCommands(ctx context.Context, changed chan<- struct{}) {
	ans, err := r.Client.Commands(ctx, 0)
	if err != nil {
		if ctx.Err() == nil {
			r.logCommandsError("belfry could not be asked for commands", err)
		}
		return
	}

	acks := make([]wire.Ack, 0, len(ans.Commands))
	for _, c := range ans.Commands {
		if ack, ok := r.do(ctx, c, changed); ok {
			acks = append(acks, ack)
		}
	}
	if len(acks) == 0 {
		return
	}

	if err := r.Client.Ack(ctx, acks); err != nil {
		if ctx.Err() == nil {
			r.logCommandsError("belfry could not be told what was done; it will ask again", err)
		}
		return
	}

	// Only once belfry knows: it retires the sentinel on this answer, and a
	// sentinel that removed itself first would leave belfry asking forever.
	if r.uninstalling.Load() {
		r.halt(service.RequestUninstall, "belfry asked this sentinel to uninstall itself; it removes itself now")
	}
}

func (r *Runner) logCommandsError(msg string, err error) {
	if r.retired(err) {
		return
	}
	if pe, ok := errors.AsType[*ProtocolError](err); ok {
		r.Log.Error(msg, "status", pe.Status, "said", pe.Message)
		return
	}
	r.Log.Warn(msg, "err", err)
}

// do carries out one command and returns its answer. ok is false when
// there is nothing to answer yet, and belfry should send it again.
func (r *Runner) do(ctx context.Context, c wire.Command, changed chan<- struct{}) (ack wire.Ack, ok bool) {
	ack = wire.Ack{ID: c.ID, Outcome: wire.OutcomeDone}

	switch {
	case c.Kind == wire.CommandUpdateCheck:
		return r.askUpdateCheck(ack), true

	case c.Kind == wire.CommandUninstall:
		// What is still in the outbox goes first; the rest of the answer
		// waits for the acknowledgement (checkCommands).
		r.uninstalling.Store(true)
		r.send(ctx)
		return ack, true

	case c.Kind == wire.CommandSettings:
		var s wire.Settings
		if err := json.Unmarshal(c.Body, &s); err != nil {
			return refuse(ack, "these settings are not what this sentinel version (%s) expects: %v", r.Version, err), true
		}
		if err := r.setSettings(s); err != nil {
			// Not answered: belfry sends them again, and saving is tried
			// again then.
			r.Log.Error("new settings could not be saved; they are in use until a restart", "err", err)
			return ack, false
		}

		r.Log.Info("the site's settings changed", "version", s.Version)
		select {
		case changed <- struct{}{}:
		default:
		}
		return ack, true

	default:
		return refuse(ack, "this sentinel version (%s) doesn't know the command %q; update it", r.Version, c.Kind.String()), true
	}
}

func refuse(ack wire.Ack, format string, args ...any) wire.Ack {
	ack.Outcome, ack.Reason = wire.OutcomeRefused, fmt.Sprintf(format, args...)
	return ack
}

// setSettings puts s in use and keeps it in the identity file, so a
// restart starts with it.
func (r *Runner) setSettings(s wire.Settings) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.ID.Settings = s
	if r.Dir == "" {
		return nil
	}
	return r.ID.save(r.Dir)
}
