package sentinelbus_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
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

// The LED as belfry tells it: from the last batch's stance and how
// recently it came, as the sentinel lights it (docs/04, "The LED").
func TestTheLEDInWords(t *testing.T) {
	now := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	pi := sentinelbus.Sentinel{Profile: sentinelbus.ProfilePi5, OS: "linux", LastSeenAt: now.Add(-20 * time.Second)}

	stance := func(until time.Duration) sentinelbus.Sentinel {
		s := pi
		s.ReportedStance = &wire.CurrentStance{ID: "a", Stance: wire.StanceConnect, Until: now.Add(until)}
		return s
	}
	offline := pi
	offline.LastSeenAt = now.Add(-6 * time.Minute)
	windows := pi
	windows.Profile, windows.OS = sentinelbus.ProfileWindowsDedicated, "windows"
	fresh := pi
	fresh.LastSeenAt = time.Time{}

	for _, tc := range []struct {
		what string
		s    sentinelbus.Sentinel
		want string
	}{
		{"passive", pi, "steady green"},
		{"a stance", stance(10 * time.Minute), "amber, blinking slowly: running a connect stance"},
		{"its last minute", stance(40 * time.Second), "amber, blinking fast"},
		{"offline", offline, "red, if it is running"},
		{"windows", windows, ""},
		{"never heard", fresh, ""},
	} {
		got := tc.s.LED(now)
		if (tc.want == "") != (got == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q…", tc.what, got, tc.want)
		}
	}
}
