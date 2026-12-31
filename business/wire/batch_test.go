package wire

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"
)

// What is failing now has three meanings on the wire, and belfry acts
// differently on each: a list, an empty one (nothing is failing), and none
// (the sentinel can't say, or is from before it was sent).
func TestABatchSaysWhatIsFailing(t *testing.T) {
	since := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	for name, tt := range map[string]struct {
		failing []FailingProbe
		want    string
	}{
		"can't say": {nil, ""},
		"nothing":   {[]FailingProbe{}, `"failing":[]`},
		"one, with no interface": {[]FailingProbe{{Probe: "dns", Target: "192.0.2.53", Since: since}},
			`"failing":[{"probe":"dns","target":"192.0.2.53","since":"2026-12-31T09:00:00Z"}]`},
		"one": {[]FailingProbe{{Probe: "gw", Target: "gateway", Iface: "wlan0", Since: since}},
			`"failing":[{"probe":"gw","target":"gateway","iface":"wlan0","since":"2026-12-31T09:00:00Z"}]`},
	} {
		b, err := json.Marshal(Batch{Protocol: Protocol, Failing: tt.failing})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b); !strings.Contains(got, tt.want) || tt.want == "" && strings.Contains(got, "failing") {
			t.Errorf("%s: %s; want %s", name, got, tt.want)
		}
		var back Batch
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if (back.Failing == nil) != (tt.failing == nil) || len(back.Failing) != len(tt.failing) || len(tt.failing) == 1 && back.Failing[0] != tt.failing[0] {
			t.Errorf("%s: read back as %+v", name, back.Failing)
		}
	}

	// What the previous version sent.
	var old Batch
	if err := json.Unmarshal([]byte(`{"protocol":1,"sentinel":"s","version":"v0.2.1","items":[]}`), &old); err != nil || old.Failing != nil {
		t.Errorf("a batch from before = %+v, %v; want it to say nothing of what is failing", old, err)
	}
}
