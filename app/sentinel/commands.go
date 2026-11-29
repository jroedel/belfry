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

// How the commands loop paces itself (obey). Variables only so its tests
// can run it in milliseconds.
var (
	// minGap is the least time between two requests for commands, so an
	// answer that comes back at once can't make a loop of them.
	minGap = time.Second

	// firstBackoff is the first pause after a request fails; each failure
	// after it doubles the pause, up to CommandsEvery.
	firstBackoff = 5 * time.Second

	// A long poll that fails after being held this long was most likely
	// cut short by something between the sentinel and belfry, such as a
	// proxy's timeout: the wait is halved, down to minWait.
	cutAfter = 10 * time.Second
)

// minWait is the shortest wait a cut-short long poll is halved to.
const minWait = 10

// obey asks belfry for commands until ctx ends, does them, and answers
// each. changed hears when the settings change.
//
// It holds a long poll open (docs/05, "Commands"): belfry answers as soon
// as there is a command, or after CommandsWait seconds with none, and the
// sentinel asks again. So a command reaches it within a second or two. A
// request that fails is followed by plain requests (wait=0) after a pause
// that grows to CommandsEvery, the fallback path's minute, until one works
// and the long poll resumes. Over the public address a proxy may end a
// held request before belfry does; a long poll cut short halves the wait
// for as long as the sentinel runs, so it fits inside whatever the proxy
// allows.
func (r *Runner) obey(ctx context.Context, changed chan<- struct{}) {
	wait, backoff := r.CommandsWait, time.Duration(0)
	for {
		w := wait
		if backoff > 0 {
			w = 0
		}

		started := time.Now()
		unanswered, err := r.checkCommands(ctx, changed, w)
		if ctx.Err() != nil {
			return
		}

		var pause time.Duration
		switch {
		case err != nil:
			if w > 0 && time.Since(started) >= cutAfter && wait > minWait {
				wait = max(wait/2, minWait)
				r.Log.Info("a request for commands was cut short; asking belfry to hold them for less", "wait_s", wait)
			}
			backoff = min(max(2*backoff, firstBackoff), r.CommandsEvery)
			pause = backoff
		case unanswered:
			// Something it couldn't do yet, such as saving settings: belfry
			// sends it again at once, so asking at once would only fail
			// again.
			backoff, pause = 0, r.CommandsEvery
		default:
			backoff, pause = 0, minGap-time.Since(started)
		}

		if pause > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
		}
	}
}

// checkCommands asks belfry once, waiting up to wait seconds, does what it
// is told and answers. unanswered is true when a command was left for
// belfry to send again.
func (r *Runner) checkCommands(ctx context.Context, changed chan<- struct{}, wait int) (unanswered bool, err error) {
	ans, err := r.Client.Commands(ctx, wait)
	if err != nil {
		if ctx.Err() == nil {
			r.logCommandsError("belfry could not be asked for commands", err)
		}
		return false, err
	}
	r.contact()

	acks := make([]wire.Ack, 0, len(ans.Commands))
	for _, c := range ans.Commands {
		if ack, ok := r.do(ctx, c, changed); ok {
			acks = append(acks, ack)
		}
	}
	unanswered = len(acks) < len(ans.Commands)
	if len(acks) == 0 {
		return unanswered, nil
	}

	if err := r.Client.Ack(ctx, acks); err != nil {
		if ctx.Err() == nil {
			r.logCommandsError("belfry could not be told what was done; it will ask again", err)
		}
		return unanswered, err
	}

	// Only once belfry knows: it retires the sentinel on this answer, and a
	// sentinel that removed itself first would leave belfry asking forever.
	if r.uninstalling.Load() {
		r.halt(service.RequestUninstall, "belfry asked this sentinel to uninstall itself; it removes itself now")
	}
	return unanswered, nil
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

	case c.Kind == wire.CommandStanceSet:
		var set wire.StanceSet
		if err := json.Unmarshal(c.Body, &set); err != nil {
			return refuse(ack, "this stance is not what this sentinel version (%s) expects: %v", r.Version, err), true
		}
		if why := r.startStance(ctx, set); why != "" {
			r.stanceEmit(stanceEvent("stance.refused", set, map[string]any{"why": why}))
			return refuse(ack, "%s", why), true
		}
		ack.Outcome = wire.OutcomeAccepted
		return ack, true

	case c.Kind == wire.CommandCheckNow, c.Kind == wire.CommandScanNow:
		// Done once rung: what the round finds follows as items, ended by
		// a check.ran or scan.ran event (docs/05, "Commands").
		bell := r.CheckNow
		if c.Kind == wire.CommandScanNow {
			bell = r.ScanNow
		}
		if bell == nil {
			return refuse(ack, "this sentinel can't run %s here (a fixture, or no probes or radios to use)", c.Kind.String()), true
		}
		bell.Ring()
		return ack, true

	case c.Kind == wire.CommandPlaceTag:
		var t wire.PlaceTag
		if err := json.Unmarshal(c.Body, &t); err != nil {
			return refuse(ack, "this place tag is not what this sentinel version (%s) expects: %v", r.Version, err), true
		}
		if why := r.placeTag(t); why != "" {
			return refuse(ack, "%s", why), true
		}
		return ack, true

	case c.Kind == wire.CommandStanceStop:
		var stop wire.StanceStop
		if err := json.Unmarshal(c.Body, &stop); err != nil {
			return refuse(ack, "this stop is not what this sentinel version (%s) expects: %v", r.Version, err), true
		}
		r.stopStance(stop.ID)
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
