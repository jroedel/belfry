package sentinel

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/wifi"
)

func ap(ssid, bssid string, freq, signal int, age time.Duration) wifi.AP {
	return wifi.AP{SSID: ssid, BSSID: bssid, FreqMHz: freq, SignalDBm: signal, Age: age,
		Kind: "wpa2-psk", PMF: "capable"}
}

func scanRig(aps, afterScan []wifi.AP) (*ScanWatch, *fakeWiFi) {
	radio := &fakeWiFi{
		radios:    []string{"wlan0"},
		aps:       map[string][]wifi.AP{"wlan0": aps},
		afterScan: map[string][]wifi.AP{"wlan0": afterScan},
	}
	w := &ScanWatch{Log: slog.New(slog.DiscardHandler), WiFi: radio}
	w.defaults()
	return w, radio
}

// Fresh results someone else's scan left are sent as they are: nothing
// goes on the air.
func TestFreshResultsAreSentWithoutScanning(t *testing.T) {
	w, radio := scanRig([]wifi.AP{
		ap("HOME-IOT", "00:00:5e:00:53:1b", 2437, -55, time.Minute),
		ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -61, 30*time.Second),
		ap("GONE", "00:00:5e:00:53:9f", 2412, -80, time.Hour),
	}, nil)

	item, ok := w.scan(t.Context(), "wlan0", false)
	if !ok || radio.scans != 0 {
		t.Fatalf("scan = %v, with %d scans of its own; want the kept results and none", ok, radio.scans)
	}
	var got []scannedAP
	if err := json.Unmarshal(item.APs, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].SSID != "HOME-IOT" || got[1].Band != "5" || got[1].Channel != 36 || got[0].Security != "wpa2-psk" || got[0].PMF != "capable" {
		t.Errorf("aps = %+v; want two, strongest first, without the one gone an hour", got)
	}
	if item.Kind != "scan" || item.Iface != "wlan0" {
		t.Errorf("item = %+v", item)
	}
}

// Stale results start a scan of its own, and what it heard is sent.
func TestStaleResultsAreScannedAgain(t *testing.T) {
	w, radio := scanRig(
		[]wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -61, 20*time.Minute)},
		[]wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -60, time.Second), ap("GUEST", "00:00:5e:00:53:2a", 5745, -74, time.Second)},
	)
	item, ok := w.scan(t.Context(), "wlan0", false)
	if !ok || radio.scans != 1 {
		t.Fatalf("scan = %v with %d scans; want one", ok, radio.scans)
	}
	var got []scannedAP
	json.Unmarshal(item.APs, &got)
	if len(got) != 2 {
		t.Errorf("aps = %+v; want what the new scan heard", got)
	}
}

func TestOnlyTheNamedRadiosAreScanned(t *testing.T) {
	w, radio := scanRig([]wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -61, time.Second)}, nil)
	radio.radios = []string{"wlan0", "wlan1"}
	w.Only = []string{"wlan1"}

	var n int
	w.scanAll(t.Context(), func(wire.Item) { n++ }, false)
	if n != 1 {
		t.Errorf("scanned %d radios; want wlan1 alone", n)
	}
}

// A scan that heard nothing says so with an empty list, and the list
// survives encoding: v0.1.0's omitempty left it out, and belfry dropped
// every such scan.
func TestAQuietScanIsSentAsAnEmptyList(t *testing.T) {
	w, _ := scanRig(nil, nil)
	item, ok := w.scan(t.Context(), "wlan0", false)
	if !ok {
		t.Fatal("a scan that heard nothing sent nothing; want an empty list")
	}
	b, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"aps":[]`) {
		t.Errorf("the item on the wire = %s; want \"aps\":[]", b)
	}
}

// A scan that failed, with nothing recent to fall back on, didn't listen:
// it sends nothing rather than tell belfry the air is empty.
func TestAFailedScanSendsNothing(t *testing.T) {
	w, radio := scanRig(nil, nil)
	radio.scanErr = errors.New("operation not possible due to RF-kill")
	if item, ok := w.scan(t.Context(), "wlan0", false); ok {
		t.Errorf("a failed scan sent %+v; want nothing", item)
	}

	// With something heard in the last two rounds, that is still sent.
	radio.aps["wlan0"] = []wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -61, 7*time.Minute)}
	if _, ok := w.scan(t.Context(), "wlan0", false); !ok {
		t.Error("a failed scan with recent results sent nothing; want what was last heard")
	}
}

// A scan of its own that heard nothing, not even the network the radio is
// associated with, didn't listen (brcmfmac asked for the wrong SSID): it
// sends nothing rather than tell belfry every network has gone (#75). Not
// associated, the same empty air is believed.
func TestAScanThatHeardNothingWhileAssociatedSendsNothing(t *testing.T) {
	stale := []wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -61, 50*time.Minute)}
	w, radio := scanRig(stale, stale)
	radio.stations = map[string]wifi.Station{"wlan0": {Iface: "wlan0", Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a"}}
	if item, ok := w.scan(t.Context(), "wlan0", true); ok || radio.scans != 1 {
		t.Errorf("scan = %+v, %v after %d scans; want one scan and nothing sent", item, ok, radio.scans)
	}
	if !w.missing["deaf:wlan0"] {
		t.Error("nothing was said in the journal")
	}

	// Once it hears its own network again, what it heard is sent.
	radio.afterScan["wlan0"] = []wifi.AP{ap("HOME-MAIN", "00:00:5e:00:53:1a", 5180, -60, 0)}
	if _, ok := w.scan(t.Context(), "wlan0", true); !ok {
		t.Error("a scan that heard its network sent nothing")
	}

	radio.stations = nil
	radio.afterScan["wlan0"] = stale
	if _, ok := w.scan(t.Context(), "wlan0", true); !ok {
		t.Error("a radio associated with nothing sent nothing; want the empty air")
	}
}
