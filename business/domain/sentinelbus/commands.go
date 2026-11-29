package sentinelbus

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
)

// settingsCommand starts a settings.update's id; the settings' version
// follows it. The id names what is being sent, so belfry keeps nothing
// about the command itself: the sentinel's acknowledged version is enough.
const settingsCommand = "settings-"

// uninstallCommand is a sentinel.uninstall's id. Like the settings, it is
// worked out from the sentinel's row rather than stored: it is sent while
// a person's request stands and the sentinel isn't retired.
const uninstallCommand = "uninstall"

// maxAcks is how many answers one acknowledgement may carry.
const maxAcks = 100

// Commands is what s should do now (docs/05, "Commands"): a
// sentinel.uninstall alone when a person has asked for one, since nothing
// else matters to a sentinel about to go; otherwise a settings.update,
// sent while the site's settings differ from the ones s last acknowledged,
// its live stance's stance.set or stance.stop (stance.go) or a walkabout's
// place.tag (walkabout.go), and an
// update.check while a person's request for one stands.
//
// s is read again first: a long poll authenticates the sentinel, then
// starts listening for its site's changes, then asks here. A request made
// between the first two (an uninstall, a check for updates) wakes nobody,
// so only a fresh read after listening has begun is sure to see it.
func (b *Business) Commands(ctx context.Context, s Sentinel) ([]wire.Command, error) {
	cur, err := b.storer.SentinelByID(ctx, s.ID)
	if err != nil {
		return nil, fmt.Errorf("reading a sentinel: %w", err)
	}
	s = cur

	if !s.UninstallRequestedAt.IsZero() {
		return []wire.Command{{ID: uninstallCommand, Kind: wire.CommandUninstall}}, nil
	}

	var cmds []wire.Command

	settings, err := b.Settings(ctx, s.SiteID)
	if err != nil {
		return nil, err
	}
	if settings.Version != s.SettingsVersion {
		body, err := json.Marshal(settings)
		if err != nil {
			return nil, err
		}
		cmds = append(cmds, wire.Command{ID: settingsCommand + settings.Version, Kind: wire.CommandSettings, Body: body})
	}

	// After the settings, so a stance runs with the site's current ones.
	stance, err := b.stanceCommands(ctx, s)
	if err != nil {
		return nil, err
	}
	cmds = append(cmds, stance...)

	// Checks and scans asked for now (connect.go).
	cmds = append(cmds, b.asked.commands(s.ID)...)

	// After the settings, so a sentinel looking for an update already has
	// the hold that goes with it.
	if !s.UpdateCheckRequestedAt.IsZero() {
		cmds = append(cmds, wire.Command{ID: updateCheckCommand, Kind: wire.CommandUpdateCheck})
	}
	return cmds, nil
}

// Ack records s's answers to its commands. An answer to a command belfry
// doesn't recognise is logged and passed over: it is most likely one
// belfry stopped sending, and the sentinel has nothing more to do with it.
//
// A settings.update that is refused is recorded as acknowledged all the
// same, so belfry doesn't send the same settings every minute to a
// sentinel that has said it can't use them. Changed settings are a new
// version and go out again.
//
// A sentinel.uninstall answered done retires the sentinel: it is removing
// itself, and will never be heard from again. One refused stays asked for,
// and the console shows it until a person retires the sentinel instead.
func (b *Business) Ack(ctx context.Context, now time.Time, s Sentinel, acks []wire.Ack) error {
	if len(acks) > maxAcks {
		return fmt.Errorf("%w: at most %d answers at a time", ErrInvalid, maxAcks)
	}

	defer b.heard.wake(s.ID)

	for _, a := range acks {
		if b.asked.answer(s.ID, a) {
			continue
		}
		if a.ID == uninstallCommand {
			if err := b.ackUninstall(ctx, now, s, a); err != nil {
				return err
			}
			continue
		}
		if ok, err := b.ackTag(ctx, s, a); ok {
			if err != nil {
				return err
			}
			continue
		}
		if ok, err := b.ackStance(ctx, now, s, a); ok {
			if err != nil {
				return err
			}
			continue
		}
		if a.ID == updateCheckCommand {
			if a.Outcome == wire.OutcomeRefused {
				b.log.Warn("a sentinel refused to check for an update", "sentinel", s.ID.String(), "why", clip(a.Reason, 200))
			}
			if err := b.storer.SetUpdateCheck(ctx, s.ID, time.Time{}); err != nil {
				return fmt.Errorf("recording a sentinel's answer: %w", err)
			}
			continue
		}

		version, ok := strings.CutPrefix(a.ID, settingsCommand)
		switch {
		case !ok || version == "" || len(version) > 64:
			b.log.Warn("a sentinel answered a command belfry doesn't know", "sentinel", s.ID.String(), "command", clip(a.ID, 80))
			continue
		case a.Outcome == wire.OutcomeAccepted:
			continue
		case a.Outcome == wire.OutcomeRefused:
			b.log.Warn("a sentinel refused its settings", "sentinel", s.ID.String(), "version", version, "why", clip(a.Reason, 200))
		}

		if err := b.storer.SetSettingsVersion(ctx, s.ID, version); err != nil {
			return fmt.Errorf("recording a sentinel's settings: %w", err)
		}
	}

	return nil
}

func (b *Business) ackUninstall(ctx context.Context, now time.Time, s Sentinel, a wire.Ack) error {
	switch {
	case s.UninstallRequestedAt.IsZero():
		b.log.Warn("a sentinel answered an uninstall nobody asked for", "sentinel", s.ID.String())
		return nil
	case a.Outcome == wire.OutcomeRefused:
		b.log.Warn("a sentinel refused to uninstall", "sentinel", s.ID.String(), "why", clip(a.Reason, 200))
		return nil
	case a.Outcome != wire.OutcomeDone:
		return nil
	}

	b.log.Info("a sentinel is uninstalling itself, as asked; retiring it", "sentinel", s.ID.String())
	return b.retireBySentinel(ctx, now, s, "uninstalled itself, as asked")
}

// waker lets a caller wait for a change to something, by id. Each id has
// one channel at a time; a change closes it, which wakes everyone holding
// it, and the next wait gets a new one. Long polls wait on their site
// (wake), and tools waiting for a sentinel's results on the sentinel
// (heard).
type waker struct {
	mu sync.Mutex
	ch map[uuid.UUID]chan struct{}
}

// next is closed at the next wake of id.
func (w *waker) next(id uuid.UUID) <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.ch == nil {
		w.ch = make(map[uuid.UUID]chan struct{})
	}
	c, ok := w.ch[id]
	if !ok {
		c = make(chan struct{})
		w.ch[id] = c
	}
	return c
}

func (w *waker) wake(id uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if c, ok := w.ch[id]; ok {
		close(c)
		delete(w.ch, id)
	}
}

// Changed is closed the next time something at siteID changes that its
// sentinels should hear of. Take it before reading the commands, so a
// change between the read and the wait is not missed.
func (b *Business) Changed(siteID uuid.UUID) <-chan struct{} { return b.wake.next(siteID) }

// WakeSite tells the sentinels at siteID that are waiting for commands to
// ask again.
func (b *Business) WakeSite(siteID uuid.UUID) { b.wake.wake(siteID) }
