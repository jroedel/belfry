package sentinelbus

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"sync"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
)

// settingsCommand starts a settings.update's id; the settings' version
// follows it. The id names what is being sent, so belfry keeps nothing
// about the command itself: the sentinel's acknowledged version is enough.
const settingsCommand = "settings-"

// maxAcks is how many answers one acknowledgement may carry.
const maxAcks = 100

// Commands is what s should do now (docs/05, "Commands"). For now that is
// at most a settings.update, sent while the site's settings differ from
// the ones s last acknowledged; stances will add stored commands.
func (b *Business) Commands(ctx context.Context, s Sentinel) ([]wire.Command, error) {
	settings, err := b.Settings(ctx, s.SiteID)
	if err != nil {
		return nil, err
	}
	if settings.Version == s.SettingsVersion {
		return nil, nil
	}

	body, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}

	return []wire.Command{{ID: settingsCommand + settings.Version, Kind: wire.CommandSettings, Body: body}}, nil
}

// Ack records s's answers to its commands. An answer to a command belfry
// doesn't recognise is logged and passed over: it is most likely one
// belfry stopped sending, and the sentinel has nothing more to do with it.
//
// A settings.update that is refused is recorded as acknowledged all the
// same, so belfry doesn't send the same settings every minute to a
// sentinel that has said it can't use them. Changed settings are a new
// version and go out again.
func (b *Business) Ack(ctx context.Context, s Sentinel, acks []wire.Ack) error {
	if len(acks) > maxAcks {
		return fmt.Errorf("%w: at most %d answers at a time", ErrInvalid, maxAcks)
	}

	for _, a := range acks {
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

// waker lets a long poll wait for a change at its site. Each site has one
// channel at a time; a change closes it, which wakes every poll holding
// it, and the next poll gets a new one.
type waker struct {
	mu sync.Mutex
	ch map[uuid.UUID]chan struct{}
}

// Changed is closed the next time something at siteID changes that its
// sentinels should hear of. Take it before reading the commands, so a
// change between the read and the wait is not missed.
func (b *Business) Changed(siteID uuid.UUID) <-chan struct{} {
	b.wake.mu.Lock()
	defer b.wake.mu.Unlock()

	if b.wake.ch == nil {
		b.wake.ch = make(map[uuid.UUID]chan struct{})
	}
	c, ok := b.wake.ch[siteID]
	if !ok {
		c = make(chan struct{})
		b.wake.ch[siteID] = c
	}
	return c
}

// WakeSite tells the sentinels at siteID that are waiting for commands to
// ask again.
func (b *Business) WakeSite(siteID uuid.UUID) {
	b.wake.mu.Lock()
	defer b.wake.mu.Unlock()

	if c, ok := b.wake.ch[siteID]; ok {
		close(c)
		delete(b.wake.ch, siteID)
	}
}
