package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/wifi"
)

// fakeWiFi answers from maps the test changes. A scan makes aps what
// afterScan holds.
type fakeWiFi struct {
	stationErr     error
	stations       map[string]wifi.Station
	radios         []string
	aps, afterScan map[string][]wifi.AP
	scans          int
	scanErr        error
}

func (f *fakeWiFi) Interfaces() ([]string, error) { return f.radios, nil }
func (f *fakeWiFi) AccessPoints(name string) ([]wifi.AP, error) {
	return f.aps[name], nil
}
func (f *fakeWiFi) Scan(_ context.Context, name string) error {
	f.scans++
	if f.scanErr != nil {
		return f.scanErr
	}
	f.aps[name] = f.afterScan[name]
	return nil
}
func (f *fakeWiFi) Close() error { return nil }
func (f *fakeWiFi) Radio(name string) (wifi.Radio, error) {
	return wifi.Radio{Iface: name, Bands: []string{"2.4", "5"}}, nil
}
func (f *fakeWiFi) Station(name string) (wifi.Station, error) {
	if f.stationErr != nil {
		return wifi.Station{}, f.stationErr
	}
	st := f.stations[name]
	st.Iface = name
	return st, nil
}

type linkRig struct {
	w     *LinkWatch
	list  []ifaces.Info
	radio *fakeWiFi
	seen  map[string]*watched
	items []wire.Item
	now   time.Time
}

func newLinkRig(t *testing.T) *linkRig {
	t.Helper()
	r := &linkRig{
		radio: &fakeWiFi{stations: map[string]wifi.Station{
			"wlan0": {Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -61, TxMbps: 433.3, RxMbps: 390, Retries: 10},
		}},
		list: []ifaces.Info{
			{Name: "lo", Up: true, Carrier: true},
			{Name: "docker0", Up: true},
			{Name: "eth0", Up: true, Carrier: true, SpeedMbps: 1000, Duplex: "full", MAC: "00:00:5e:00:53:01"},
			{Name: "wlan0", Up: true, Carrier: true, Wireless: true, MAC: "00:00:5e:00:53:02", Addrs: []string{"192.0.2.41/24"}},
		},
		seen: map[string]*watched{},
		now:  time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC),
	}
	r.w = &LinkWatch{
		Log:    slog.New(slog.DiscardHandler),
		Ifaces: func() ([]ifaces.Info, error) { return slices.Clone(r.list), nil },
		WiFi:   r.radio,
		Route: func() (netinfo.Route, error) {
			return netinfo.Route{Iface: "wlan0", Gateway: netip.MustParseAddr("192.0.2.1")}, nil
		},
	}
	r.w.defaults()
	return r
}

func (r *linkRig) sample() {
	r.w.sample(func(it wire.Item) { r.items = append(r.items, it) }, r.seen, r.now)
	r.now = r.now.Add(10 * time.Second)
}

// take returns what was emitted since the last take.
func (r *linkRig) take() []wire.Item {
	out := r.items
	r.items = nil
	return out
}

func kinds(items []wire.Item) []string {
	var out []string
	for _, it := range items {
		if it.Kind == "event" {
			out = append(out, it.Type+"@"+it.Iface)
		} else {
			out = append(out, it.Kind+"@"+it.Iface)
		}
	}
	slices.Sort(out)
	return out
}

func TestTheFirstSampleReportsEachLink(t *testing.T) {
	r := newLinkRig(t)
	r.sample()
	items := r.take()
	if got := kinds(items); !slices.Equal(got, []string{"link@eth0", "link@wlan0"}) {
		t.Fatalf("first sample = %v; want a link for eth0 and wlan0, not lo or docker0", got)
	}
	for _, it := range items {
		if it.Iface != "wlan0" {
			continue
		}
		var st linkState
		json.Unmarshal(it.State, &st)
		if st.SSID != "HOME-MAIN" || st.Band != "5" || st.Channel != 36 || st.Gateway != "192.0.2.1" || st.Addresses[0] != "192.0.2.41/24" {
			t.Errorf("wlan0's state = %+v", st)
		}
	}

	// Nothing changed: nothing sent.
	r.sample()
	if got := r.take(); len(got) != 0 {
		t.Errorf("an unchanged sample sent %v", kinds(got))
	}
}

func TestChangesBecomeEvents(t *testing.T) {
	r := newLinkRig(t)
	r.sample()
	r.take()

	// A roam to another access point of the same network, on another band.
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1b", FreqMHz: 2437, SignalDBm: -58, Retries: 2}
	// The cable renegotiates at 100 Mb/s, then is pulled.
	r.list[2].SpeedMbps = 100
	r.sample()
	if got := kinds(r.take()); !slices.Equal(got, []string{"join.band_changed@wlan0", "join.roamed@wlan0", "link.speed_changed@eth0", "link@eth0", "link@wlan0"}) {
		t.Errorf("after a roam and a slower cable = %v", got)
	}

	r.list[2].Carrier, r.list[2].SpeedMbps = false, 0
	r.sample()
	if got := kinds(r.take()); !slices.Equal(got, []string{"link.down@eth0", "link@eth0"}) {
		t.Errorf("after the cable is pulled = %v", got)
	}
	r.list[2].Carrier = true
	r.sample()
	if got := kinds(r.take()); !slices.Equal(got, []string{"link.up@eth0", "link@eth0"}) {
		t.Errorf("after it is back = %v", got)
	}

	// The adapter goes away altogether.
	r.list = slices.Delete(r.list, 3, 4)
	r.sample()
	if got := kinds(r.take()); !slices.Equal(got, []string{"link.down@wlan0", "link@wlan0"}) {
		t.Errorf("after wlan0 goes away = %v", got)
	}
}

func TestAWeakLinkIsSaidOnceAMinuteIn(t *testing.T) {
	r := newLinkRig(t)
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -80}

	var weak int
	for range 12 { // two minutes of samples
		r.sample()
		for _, it := range r.take() {
			if it.Type == "link.weak" {
				weak++
			}
		}
	}
	if weak != 1 {
		t.Errorf("link.weak said %d times in two weak minutes; want once", weak)
	}

	// Better, then weak again: said again a minute later.
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -60}
	r.sample()
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -80}
	weak = 0
	for range 8 {
		r.sample()
		for _, it := range r.take() {
			if it.Type == "link.weak" {
				weak++
			}
		}
	}
	if weak != 1 {
		t.Errorf("after recovering, link.weak said %d times; want once more", weak)
	}
}

func TestTheSitesWeakThresholdIsUsed(t *testing.T) {
	r := newLinkRig(t)
	settings := wire.Settings{Thresholds: wire.Thresholds{WeakDBm: -65}}
	r.w.Settings = func() wire.Settings { return settings }
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -70}

	weak := func() (said []map[string]string) {
		for range 7 {
			r.sample()
			for _, it := range r.take() {
				if it.Type == "link.weak" {
					var body map[string]string
					if err := json.Unmarshal(it.Body, &body); err != nil {
						t.Fatal(err)
					}
					said = append(said, body)
				}
			}
		}
		return said
	}

	// −70 is fine by the default, weak by the site's −65.
	if got := weak(); len(got) != 1 || got[0]["below_dbm"] != "-65" {
		t.Errorf("at −70 dBm with the site's −65 = %v; want one link.weak below −65", got)
	}

	// The site's declared state changes back: the next round uses it.
	settings = wire.Settings{}
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -60}
	r.sample()
	r.take()
	r.radio.stations["wlan0"] = wifi.Station{Associated: true, SSID: "HOME-MAIN", BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, SignalDBm: -70}
	if got := weak(); len(got) != 0 {
		t.Errorf("at −70 dBm with no site threshold = %v; want nothing (−75 is the default)", got)
	}
}

func TestTheMinuteIsSummarised(t *testing.T) {
	r := newLinkRig(t)
	for i := range 6 {
		st := r.radio.stations["wlan0"]
		st.SignalDBm, st.Retries = -60-i, 10+3*i
		r.radio.stations["wlan0"] = st
		r.sample()
	}
	r.take()
	r.w.summarise(func(it wire.Item) { r.items = append(r.items, it) }, r.seen)

	got := map[string]wire.Item{}
	for _, it := range r.take() {
		got[it.Metric+"@"+it.Iface] = it
	}
	if rssi := got["wifi.rssi_dbm@wlan0"]; rssi.N != 6 || rssi.Min != -65 || rssi.Max != -60 || rssi.Last != -65 {
		t.Errorf("rssi = %+v", rssi)
	}
	if retries := got["wifi.retries@wlan0"]; retries.N != 5 || retries.Mean != 3 {
		t.Errorf("retries = %+v; want 5 changes of 3", retries)
	}
	if speed := got["wired.speed_mbps@eth0"]; speed.N != 6 || speed.Last != 1000 {
		t.Errorf("wired speed = %+v", speed)
	}
	if _, ok := got["wifi.rssi_dbm@eth0"]; ok {
		t.Error("eth0 has a signal")
	}

	// The next minute starts empty.
	r.w.summarise(func(it wire.Item) { r.items = append(r.items, it) }, r.seen)
	if left := r.take(); len(left) != 0 {
		t.Errorf("an empty minute emitted %v", left)
	}
}

func TestOnlyTheNamedInterfaces(t *testing.T) {
	r := newLinkRig(t)
	r.w.Only = []string{"eth0"}
	r.sample()
	if got := kinds(r.take()); !slices.Equal(got, []string{"link@eth0"}) {
		t.Errorf("with --iface eth0 = %v", got)
	}
}

// What the interfaces can do is told at the first reading, and again only
// when it changes.
func TestCapabilitiesAreToldWhenTheyChange(t *testing.T) {
	r := newLinkRig(t)
	var told [][]wire.Capability
	r.w.Capabilities = func(c []wire.Capability) { told = append(told, c) }
	r.w.VLANs = true

	r.sample()
	r.sample()
	if len(told) != 1 {
		t.Fatalf("told %d times; want once", len(told))
	}
	want := []wire.Capability{
		{Iface: "eth0", VLAN: true},
		{Iface: "wlan0", Wireless: true, Bands: []string{"2.4", "5"}},
	}
	if !slices.EqualFunc(told[0], want, sameCapability) {
		t.Errorf("told %+v; want %+v", told[0], want)
	}

	// A USB radio plugged in.
	r.list = append(r.list, ifaces.Info{Name: "wlan1", Up: true, Wireless: true})
	r.sample()
	if len(told) != 2 || len(told[1]) != 3 || told[1][2].Iface != "wlan1" {
		t.Errorf("after a radio was plugged in: %+v", told)
	}
}

// A station read that fails while the link has carrier is no answer: the
// link keeps the network it was last read on, and nothing is sent, for up
// to a minute (#86). Past that, it is sent as it can be read. A read that
// works and says it isn't associated is believed at once.
func TestAFailedStationReadIsNotALinkChange(t *testing.T) {
	r := newLinkRig(t)
	r.sample()
	r.take()

	r.radio.stationErr = errors.New("interrupted system call")
	for range 5 {
		r.sample()
	}
	if got := r.take(); len(got) != 0 {
		t.Fatalf("a failed read sent %v; want nothing", kinds(got))
	}
	r.radio.stationErr = nil
	r.sample()
	if got := r.take(); len(got) != 0 {
		t.Fatalf("the read working again sent %v; want nothing", kinds(got))
	}

	// A minute of failures is sent as what can be read.
	r.radio.stationErr = errors.New("interrupted system call")
	for range 7 {
		r.sample()
	}
	got := r.take()
	if len(got) != 1 || got[0].Kind != "link" || strings.Contains(string(got[0].State), "ssid") {
		t.Fatalf("after a minute of failed reads, sent %v: %s; want the link without its network", kinds(got), stateOf(got))
	}

	// A read that says it isn't associated is believed at once.
	r.radio.stationErr = nil
	r.sample()
	r.take()
	r.radio.stations["wlan0"] = wifi.Station{}
	r.sample()
	if got := r.take(); len(got) != 1 || strings.Contains(string(got[0].State), "ssid") {
		t.Errorf("a read saying not associated sent %v: %s", kinds(got), stateOf(got))
	}
}

func stateOf(items []wire.Item) string {
	var out []string
	for _, it := range items {
		out = append(out, string(it.State))
	}
	return strings.Join(out, " ")
}
