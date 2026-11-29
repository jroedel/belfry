package sentinelbus

import (
	"encoding/json/jsontext"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Each refusal names its check, because the name is all belfry's log says
// about a dropped item.
func TestAcceptableSaysWhy(t *testing.T) {
	now := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	at := now.Add(-time.Minute)
	big := jsontext.Value(`[{"ssid":"` + strings.Repeat("a", maxJSON) + `"}]`)

	for _, tc := range []struct {
		item wire.Item
		why  string
	}{
		{wire.Item{Kind: "scan", At: at, APs: jsontext.Value(`[]`)}, ""},
		{wire.Item{Kind: "event", At: at, Type: "link.up"}, ""},
		{wire.Item{Kind: "telepathy", At: at}, "a kind belfry doesn't know"},
		{wire.Item{Kind: "test", At: at}, "a test result outside a test run"},
		{wire.Item{Kind: "log", At: now.AddDate(0, 0, -36), Line: "x"}, "stamped more than 35 days ago"},
		{wire.Item{Kind: "log", At: now.Add(25 * time.Hour), Line: "x"}, "stamped more than a day ahead"},
		{wire.Item{Kind: "observation", At: at, Metric: "probe.dns.ms"}, "an observation with no metric or no samples"},
		{wire.Item{Kind: "event", At: at}, "an event with no type"},
		{wire.Item{Kind: "log", At: at}, "an empty log line"},
		{wire.Item{Kind: "link", At: at}, "no JSON where it needs some"},
		{wire.Item{Kind: "scan", At: at, APs: big}, "JSON over 64 KiB"},
		{wire.Item{Kind: "scan", At: at, APs: jsontext.Value(`["\u0000"`)}, "a NUL that couldn't be taken out"},
	} {
		if _, why := acceptable(now, withoutNUL(tc.item)); why != tc.why {
			t.Errorf("%s item: why = %q; want %q", tc.item.Kind, why, tc.why)
		}
	}
}
