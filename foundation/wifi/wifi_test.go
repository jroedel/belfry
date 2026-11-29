package wifi_test

import (
	"testing"

	"github.com/jroedel/belfry/foundation/wifi"
)

func TestBandAndChannel(t *testing.T) {
	for _, tc := range []struct {
		freq    int
		band    string
		channel int
	}{
		{2412, "2.4", 1}, {2437, "2.4", 6}, {2484, "2.4", 14},
		{5180, "5", 36}, {5745, "5", 149}, {5825, "5", 165},
		{5955, "6", 1}, {6115, "6", 33}, {5935, "6", 2},
		{0, "", 0},
	} {
		if b, c := wifi.Band(tc.freq), wifi.Channel(tc.freq); b != tc.band || c != tc.channel {
			t.Errorf("%d MHz = band %q channel %d; want %q, %d", tc.freq, b, c, tc.band, tc.channel)
		}
	}
}
