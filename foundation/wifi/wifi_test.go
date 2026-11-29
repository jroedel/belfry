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

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		name string
		rsn  bool
		akms []uint32
		caps uint16
		want wifi.Security
	}{
		{"open", false, nil, 0, wifi.Security{Kind: "open", PMF: "off"}},
		{"wpa2", true, []uint32{0x000FAC02}, 0, wifi.Security{Kind: "wpa2-psk", PMF: "off"}},
		{"wpa2 with ft", true, []uint32{0x000FAC02, 0x000FAC04}, 0x0080, wifi.Security{Kind: "wpa2-psk", FT: true, PMF: "capable"}},
		{"wpa3", true, []uint32{0x000FAC08}, 0x00C0, wifi.Security{Kind: "wpa3-sae", PMF: "required"}},
		{"transition", true, []uint32{0x000FAC02, 0x000FAC08}, 0x0080, wifi.Security{Kind: "wpa3-transition", PMF: "capable"}},
		{"enterprise", true, []uint32{0x000FAC01, 0x000FAC03}, 0, wifi.Security{Kind: "wpa2-enterprise", FT: true, PMF: "off"}},
		{"192-bit", true, []uint32{0x000FAC0C}, 0x00C0, wifi.Security{Kind: "wpa3-enterprise-192", PMF: "required"}},
		{"owe", true, []uint32{0x000FAC12}, 0x00C0, wifi.Security{Kind: "owe", PMF: "required"}},
		{"unknown", true, []uint32{0x00506F01}, 0, wifi.Security{Kind: "other", PMF: "off"}},
	} {
		if got := wifi.Classify(tc.rsn, tc.akms, tc.caps); got != tc.want {
			t.Errorf("%s = %+v; want %+v", tc.name, got, tc.want)
		}
	}
}

func TestSSID(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"a-hall", "a-hall"},
		{"", ""},
		{"\x00\x00\x00\x00\x00\x00", ""}, // a hidden network, NUL-padded to its name's length
		{"a-hall\x00", "a-hall"},         // padding after the name
		{"caf\xe9", "caf�"},              // Latin-1, not UTF-8
		{"café ☕", "café ☕"},             // UTF-8 is kept
		{"tab\there", "tab\there"},       // other control characters are the name's own
		{"\xff\x00\xfe", "�"},            // runs of invalid bytes become one U+FFFD
	} {
		if got := wifi.SSID(tc.raw); got != tc.want {
			t.Errorf("SSID(%q) = %q; want %q", tc.raw, got, tc.want)
		}
	}
}
