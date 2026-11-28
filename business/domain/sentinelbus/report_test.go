package sentinelbus_test

import (
	"testing"
	"time"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
)

// docs/07: silent after two quiet minutes, offline after five.
func TestStatus(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

	for quiet, want := range map[time.Duration]sentinelbus.Status{
		0:                           sentinelbus.StatusReporting,
		2*time.Minute - time.Second: sentinelbus.StatusReporting,
		2 * time.Minute:             sentinelbus.StatusSilent,
		5*time.Minute - time.Second: sentinelbus.StatusSilent,
		5 * time.Minute:             sentinelbus.StatusOffline,
		24 * time.Hour:              sentinelbus.StatusOffline,
	} {
		s := sentinelbus.Sentinel{LastSeenAt: now.Add(-quiet)}
		if got := s.Status(now); got != want {
			t.Errorf("quiet for %v: %q; want %q", quiet, got, want)
		}
	}

	if got := (sentinelbus.Sentinel{}).Status(now); got != sentinelbus.StatusNew {
		t.Errorf("never heard from: %q", got)
	}
}
