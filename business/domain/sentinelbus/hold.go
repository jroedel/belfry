package sentinelbus

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
)

// Self-update, belfry's side (docs/11, "Sentinels update themselves"): the
// site's hold rides in the settings, a rolled-back update sets one, and a
// person can ask a sentinel to look for an update now.

// updateCheckCommand is an update.check's id. Like the uninstall, it is
// worked out from the sentinel's row: sent while a person's request stands,
// cleared by any answer.
const updateCheckCommand = "update-check"

// UseUpdateHold makes fn the source of each site's hold, which the
// settings carry. Without one there is no hold.
func (b *Business) UseUpdateHold(fn func(ctx context.Context, siteID uuid.UUID) (string, error)) {
	b.hold = fn
}

// OnRolledBack adds fn to what hears of a sentinel reporting
// sentinel.update_rolled_back, after its batch is stored.
func (b *Business) OnRolledBack(fn func(ctx context.Context, siteID uuid.UUID, sentinel, from, to string)) {
	b.onRolledBack = append(b.onRolledBack, fn)
}

// heardRollbacks tells onRolledBack of each rollback in batch. The hold it
// leads to is belfry's own act, after the batch, so a failure there loses
// no report.
func (b *Business) heardRollbacks(ctx context.Context, s Sentinel, batch wire.Batch) {
	if len(b.onRolledBack) == 0 {
		return
	}
	for _, it := range batch.Items {
		if it.Kind != wire.KindEvent.String() || it.Type != "sentinel.update_rolled_back" {
			continue
		}
		var v struct{ From, To string }
		if json.Unmarshal(it.Body, &v, json.MatchCaseInsensitiveNames(true)) != nil {
			continue
		}
		for _, fn := range b.onRolledBack {
			fn(ctx, s.SiteID, s.Name, v.From, v.To)
		}
	}
}

// RequestUpdateCheck asks a sentinel to look for an update now. Only the
// site's admins and owners may. It is not audited: it changes nothing by
// itself, and what a sentinel may install is the release key's and the
// site's hold's to say.
func (b *Business) RequestUpdateCheck(ctx context.Context, now time.Time, actor userbus.Person, a sitebus.Access, siteID, sentinelID uuid.UUID) error {
	switch {
	case !a.CanView(siteID):
		return sitebus.ErrNotFound
	case !a.CanAdmin(siteID):
		return sitebus.ErrForbidden
	}

	s, err := b.storer.SentinelByID(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && s.SiteID != siteID):
		return sitebus.ErrNotFound
	case err != nil:
		return fmt.Errorf("reading a sentinel: %w", err)
	case !s.RetiredAt.IsZero():
		return fmt.Errorf("%w: %s is retired", ErrInvalid, s.Name)
	}

	if err := b.storer.SetUpdateCheck(ctx, sentinelID, now); err != nil {
		return fmt.Errorf("asking a sentinel to check for an update: %w", err)
	}
	b.log.Info("a sentinel was asked to check for an update", "sentinel", sentinelID.String(), "by", actor.ID.String())
	b.WakeSite(siteID)
	return nil
}
