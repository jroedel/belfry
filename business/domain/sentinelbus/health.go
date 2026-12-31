package sentinelbus

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jroedel/belfry/foundation/pgdb"
)

// Events belfry raises itself, and the episodes events belong to
// (docs/07).
//
// A sentinel's reporting is a status worked out from when belfry last heard
// it (report.go). Sweep, run every minute, turns a change of it into
// events: sentinel.silent after 2 minutes, sentinel.offline after 5, and
// ingest says sentinel.back when it reports again. The sentinel row keeps
// what was last said, so each is said once.

// Episode is the key that groups an event with the ones that continue or
// end it: a probe's failing and recovered events, by interface, probe and
// target; a link's events, by interface; a sentinel's reporting. "" for an
// event that stands alone.
func Episode(typ, iface, target string, body jsontext.Value) string {
	family, _, _ := strings.Cut(typ, ".")
	switch family {
	case "probe":
		var b struct {
			Probe string `json:"probe"`
		}
		json.Unmarshal(body, &b)
		return probeEpisode(iface, b.Probe, target)
	case "link", "join":
		return "link:" + iface
	case "sentinel":
		if typ == "sentinel.silent" || typ == "sentinel.offline" || typ == "sentinel.back" {
			return "sentinel"
		}
	case "clock":
		return "clock"
	}
	return ""
}

func probeEpisode(iface, probe, target string) string {
	return "probe:" + iface + ":" + probe + ":" + target
}

// Sweep raises sentinel.silent and sentinel.offline for each sentinel whose
// reporting changed since it was last said, and reports how many it raised.
func (b *Business) Sweep(ctx context.Context, now time.Time) (int, error) {
	watched, err := b.storer.Watched(ctx)
	if err != nil {
		return 0, fmt.Errorf("listing sentinels to watch: %w", err)
	}

	var raised int
	var errs []error
	for _, s := range watched {
		st := s.Status(now)
		if (st != StatusSilent && st != StatusOffline) || Status(s.Health) == st {
			continue
		}
		ok, err := b.sayQuiet(ctx, now, s)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			raised++
		}
	}
	return raised, errors.Join(errs...)
}

// sayQuiet raises the event for s's reporting, under the row's lock, after
// checking again: a batch may have arrived since s was read.
func (b *Business) sayQuiet(ctx context.Context, now time.Time, s Sentinel) (bool, error) {
	var raised bool
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		cur, err := store.LockSentinel(ctx, s.ID)
		if err != nil {
			return err
		}
		st := cur.Status(now)
		if !cur.RetiredAt.IsZero() || (st != StatusSilent && st != StatusOffline) || Status(cur.Health) == st {
			return nil
		}

		quiet := strconv.Itoa(int(now.Sub(cur.LastSeenAt).Seconds()))
		body, _ := json.Marshal(map[string]string{"last_seen": cur.LastSeenAt.UTC().Format(time.RFC3339), "quiet_s": quiet})
		if err := store.InsertEvent(ctx, cur, now, "sentinel."+string(st), body); err != nil {
			return err
		}
		raised = true
		return store.SetHealth(ctx, cur.ID, string(st))
	})
	if err != nil {
		return false, fmt.Errorf("saying sentinel %s is %s: %w", s.ID, s.Status(now), err)
	}
	return raised, nil
}
