package sentinelbus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"uuid"

	"github.com/jroedel/belfry/business/wire"
)

// Settings is what the sentinels at a site are told about how to run, with
// its Version worked out.
func (b *Business) Settings(ctx context.Context, siteID uuid.UUID) (wire.Settings, error) {
	p, err := b.probes(ctx, siteID)
	if err != nil {
		return wire.Settings{}, fmt.Errorf("reading the site's probe targets: %w", err)
	}

	s := wire.Settings{BatchSeconds: batchSeconds, Probes: p}
	if b.hold != nil {
		if s.UpdateHold, err = b.hold(ctx, siteID); err != nil {
			return wire.Settings{}, err
		}
	}
	if b.thresholds != nil {
		if s.Thresholds, err = b.thresholds(ctx, siteID); err != nil {
			return wire.Settings{}, err
		}
	}
	s.Version, err = settingsVersion(s)
	return s, err
}

// UseThresholds makes fn the source of each site's thresholds, which the
// settings carry. Without one, or while a site declares none, the
// settings leave them out and so keep the Version they had: a site's
// sentinels are sent new settings only once its declared state says
// something they use.
func (b *Business) UseThresholds(fn func(ctx context.Context, siteID uuid.UUID) (wire.Thresholds, error)) {
	b.thresholds = fn
}

// settingsVersion names s by its content: the first 8 bytes of the SHA-256
// of its JSON, with Version empty. The same settings always get the same
// name, so belfry keeps nothing to know whether a sentinel has the current
// ones; it compares names. A collision would only delay one update until
// the settings next change.
func settingsVersion(s wire.Settings) (string, error) {
	s.Version = ""

	body, err := json.Marshal(s, json.Deterministic(true))
	if err != nil {
		return "", err
	}

	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:8]), nil
}
