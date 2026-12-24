package sentinel

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/wifi"
)

// LinkWatch is the link reader (docs/04, R4–R6): every interface's state,
// as a link item whenever it changes, and each minute's summary of its
// signal, rates and speed.
//
// It samples every ten seconds. docs/04 also wants a change noticed the
// moment netlink announces it; polling stands in for that, so a change
// shows within ten seconds rather than at once.
type LinkWatch struct {
	Log *slog.Logger

	// Ifaces lists the interfaces; ifaces.System().List outside tests.
	Ifaces func() ([]ifaces.Info, error)
	// WiFi reads what a wireless interface is attached to; nil where
	// there is no reader, which is logged once.
	WiFi wifi.Reader
	// Route is the default route, for each link's gateway.
	Route func() (netinfo.Route, error)

	// Only limits the interfaces watched, by name (`run --iface`). Empty
	// watches every one but the loopback and the virtual ones: tailscale*,
	// docker*, veth*, br-* and virbr*.
	Only []string

	// Every is how often interfaces are read (10 s), Summary how often
	// metrics are summarised (a minute).
	Every, Summary time.Duration

	// A Wi-Fi link is weak below WeakDBm for WeakFor (a minute). WeakDBm
	// comes from the site's declared state through Settings, read each
	// round so an approved change takes effect without a restart; WeakDBm
	// here is used when the settings carry none, and −75 dBm when neither
	// does.
	Settings func() wire.Settings
	WeakDBm  int
	WeakFor  time.Duration

	// Capabilities hears what the watched interfaces can do, at the first
	// reading and whenever that changes; nil hears nothing. VLANs says
	// whether this system can make 802.1Q subinterfaces on a wired one
	// (Linux can; docs/13 says Windows can't).
	Capabilities func([]wire.Capability)
	VLANs        bool

	radios   map[string]wifi.Radio
	lastCaps []wire.Capability

	mu      sync.Mutex
	missing map[string]bool
}

// linkState is a link item's state (docs/05, "What is sent").
type linkState struct {
	Up        bool     `json:"up"`
	Carrier   bool     `json:"carrier"`
	MAC       string   `json:"mac,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	SpeedMbps int      `json:"speed_mbps,omitempty"`
	Duplex    string   `json:"duplex,omitempty"`
	VLAN      int      `json:"vlan,omitempty"`
	Wireless  bool     `json:"wireless,omitempty"`
	SSID      string   `json:"ssid,omitempty"`
	BSSID     string   `json:"bssid,omitempty"`
	Band      string   `json:"band,omitempty"`
	Channel   int      `json:"channel,omitempty"`
	FreqMHz   int      `json:"freq_mhz,omitempty"`
}

// watched is what LinkWatch remembers of one interface.
type watched struct {
	state linkState
	body  []byte

	rssi, tx, rx, retries, speed samples
	lastRetries                  int
	haveRetries                  bool

	weakSince time.Time
	weakSaid  bool

	// unreadSince is when the station reads began failing, zero while
	// they work (holdStation).
	unreadSince time.Time
}

// stationHold is how long a link whose station can't be read keeps the
// network it was last read on.
const stationHold = time.Minute

// holdStation fills st with the network the link was last read on, when
// the station read failed but the link still has carrier, and reports
// whether it did.
//
// A failed read is not an answer. brcmfmac's station query is now and then
// interrupted (GET STA INFO failed, -512, ERESTARTSYS) while the link
// carries on, and sent as read, that sample was a link with no network: a
// disconnection and a reconnection ten seconds apart that never happened,
// in the link's history and in drift (#86). Only a read that works says
// the link isn't associated. A read that keeps failing for stationHold
// isn't a hiccup, and the link is sent as it can be read; the journal says
// once why.
func (w *LinkWatch) holdStation(name string, iw *watched, st *linkState, err error, now time.Time) bool {
	if iw.unreadSince.IsZero() {
		iw.unreadSince = now
	}
	prev := iw.state
	if !st.Carrier || prev.SSID == "" && prev.BSSID == "" || now.Sub(iw.unreadSince) >= stationHold {
		w.reportMissing("station:"+name, "what "+name+" is attached to can't be read; its link is sent without its network", err)
		return false
	}
	st.SSID, st.BSSID, st.FreqMHz, st.Band, st.Channel = prev.SSID, prev.BSSID, prev.FreqMHz, prev.Band, prev.Channel
	return true
}

func (w *LinkWatch) Name() string { return "link" }

func (w *LinkWatch) defaults() {
	if w.Every <= 0 {
		w.Every = 10 * time.Second
	}
	if w.Summary <= 0 {
		w.Summary = time.Minute
	}
	if w.WeakDBm == 0 {
		w.WeakDBm = -75
	}
	if w.WeakFor <= 0 {
		w.WeakFor = time.Minute
	}
	if w.missing == nil {
		w.missing = map[string]bool{}
	}
	if w.radios == nil {
		w.radios = map[string]wifi.Radio{}
	}
}

// Run reads the interfaces until ctx ends.
func (w *LinkWatch) Run(ctx context.Context, emit func(wire.Item)) error {
	w.defaults()
	if w.WiFi == nil {
		w.reportMissing("wifi", "Wi-Fi can't be read here; links are reported without signal, network or access point", nil)
	}

	seen := map[string]*watched{}
	tick := time.NewTicker(w.Every)
	defer tick.Stop()
	summary := time.NewTicker(w.Summary)
	defer summary.Stop()

	w.sample(emit, seen, time.Now())
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			w.sample(emit, seen, now)
		case <-summary.C:
			w.summarise(emit, seen)
		}
	}
}

// wanted reports whether an interface is watched.
func (w *LinkWatch) wanted(name string) bool { return watchable(w.Only, name) }

// watchable reports whether a reader watches an interface: one of only
// when only names any, else every one but the loopback and the virtual
// ones.
func watchable(only []string, name string) bool {
	if len(only) > 0 {
		return slices.Contains(only, name)
	}
	if name == "lo" {
		return false
	}
	for _, p := range []string{"tailscale", "docker", "veth", "br-", "virbr"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

func (w *LinkWatch) sample(emit func(wire.Item), seen map[string]*watched, now time.Time) {
	list, err := w.Ifaces()
	if err != nil {
		w.reportMissing("ifaces", "the network interfaces can't be read here; no links are reported", err)
		return
	}
	var route netinfo.Route
	if w.Route != nil {
		route, _ = w.Route()
	}

	present := map[string]bool{}
	var caps []wire.Capability
	for _, info := range list {
		if !w.wanted(info.Name) {
			continue
		}
		present[info.Name] = true
		caps = append(caps, w.capability(info))

		st := linkState{
			Up: info.Up, Carrier: info.Carrier, MAC: info.MAC, Addresses: info.Addrs,
			SpeedMbps: info.SpeedMbps, Duplex: info.Duplex, VLAN: info.VLAN, Wireless: info.Wireless,
		}
		if route.Iface == info.Name && route.Gateway.IsValid() {
			st.Gateway = route.Gateway.String()
		}

		iw := seen[info.Name]
		if iw == nil {
			iw = &watched{}
			seen[info.Name] = iw
		}

		var sta wifi.Station
		held := false
		if info.Wireless && w.WiFi != nil {
			sta, err = w.WiFi.Station(info.Name)
			switch {
			case err == nil:
				iw.unreadSince = time.Time{}
				if sta.Associated {
					st.SSID, st.BSSID, st.FreqMHz = sta.SSID, sta.BSSID, sta.FreqMHz
					st.Band, st.Channel = wifi.Band(sta.FreqMHz), wifi.Channel(sta.FreqMHz)
				}
			default:
				held = w.holdStation(info.Name, iw, &st, err, now)
			}
		}

		w.changed(emit, info.Name, iw, st)
		if !held {
			w.measure(emit, info.Name, iw, st, sta, now)
		}
	}

	w.tellCapabilities(caps)

	// An interface that went away (a USB adapter pulled out) is down.
	for name, iw := range seen {
		if present[name] {
			continue
		}
		if iw.state.Carrier {
			emit(event("link.down", "", name, map[string]string{"why": "the interface went away"}))
		}
		body, _ := json.Marshal(linkState{})
		emit(wire.Item{Kind: wire.KindLink.String(), Iface: name, State: body})
		delete(seen, name)
	}
}

// changed emits a link item when an interface's state differs from the last
// one sent, and the events the change amounts to.
func (w *LinkWatch) changed(emit func(wire.Item), name string, iw *watched, st linkState) {
	body, err := json.Marshal(st, json.Deterministic(true))
	if err != nil || bytes.Equal(body, iw.body) {
		return
	}
	first, prev := iw.body == nil, iw.state
	iw.state, iw.body = st, body
	emit(wire.Item{Kind: wire.KindLink.String(), Iface: name, State: body})
	if first {
		return
	}

	switch {
	case prev.Carrier && !st.Carrier:
		emit(event("link.down", "", name, nil))
	case !prev.Carrier && st.Carrier:
		emit(event("link.up", "", name, nil))
	}
	if prev.SpeedMbps > 0 && st.SpeedMbps > 0 && prev.SpeedMbps != st.SpeedMbps {
		emit(event("link.speed_changed", "", name, map[string]string{
			"from_mbps": strconv.Itoa(prev.SpeedMbps), "to_mbps": strconv.Itoa(st.SpeedMbps),
		}))
	}
	if prev.SSID != "" && prev.SSID == st.SSID && prev.BSSID != "" && st.BSSID != "" && prev.BSSID != st.BSSID {
		emit(event("join.roamed", "", name, map[string]string{"ssid": st.SSID, "from": prev.BSSID, "to": st.BSSID}))
	}
	if prev.Band != "" && st.Band != "" && prev.Band != st.Band {
		emit(event("join.band_changed", "", name, map[string]string{"from": prev.Band, "to": st.Band}))
	}
}

// measure adds a sample's numbers to the minute's summaries, and says when
// a Wi-Fi link has been weak for long enough.
func (w *LinkWatch) measure(emit func(wire.Item), name string, iw *watched, st linkState, sta wifi.Station, now time.Time) {
	if !st.Wireless && st.Carrier && st.SpeedMbps > 0 {
		iw.speed.add(float64(st.SpeedMbps))
	}
	if !sta.Associated {
		iw.haveRetries, iw.weakSince, iw.weakSaid = false, time.Time{}, false
		return
	}

	if sta.SignalDBm != 0 {
		iw.rssi.add(float64(sta.SignalDBm))
	}
	if sta.TxMbps > 0 {
		iw.tx.add(sta.TxMbps)
	}
	if sta.RxMbps > 0 {
		iw.rx.add(sta.RxMbps)
	}
	// Retries count up from the association; a smaller number is a new
	// association, which starts the count again.
	if iw.haveRetries && sta.Retries >= iw.lastRetries {
		iw.retries.add(float64(sta.Retries - iw.lastRetries))
	}
	iw.lastRetries, iw.haveRetries = sta.Retries, true

	below := w.weakDBm()
	if sta.SignalDBm == 0 || sta.SignalDBm >= below {
		iw.weakSince, iw.weakSaid = time.Time{}, false
		return
	}
	if iw.weakSince.IsZero() {
		iw.weakSince = now
	}
	if !iw.weakSaid && now.Sub(iw.weakSince) >= w.WeakFor {
		iw.weakSaid = true
		emit(event("link.weak", "", name, map[string]string{
			"signal_dbm": strconv.Itoa(sta.SignalDBm), "below_dbm": strconv.Itoa(below),
		}))
	}
}

// capability is what info's interface can do. A radio's abilities are
// read once, as they don't change while it is plugged in.
func (w *LinkWatch) capability(info ifaces.Info) wire.Capability {
	c := wire.Capability{Iface: info.Name, Wireless: info.Wireless, VLAN: w.VLANs && !info.Wireless && info.VLAN == 0}
	if !info.Wireless || w.WiFi == nil {
		return c
	}
	r, ok := w.radios[info.Name]
	if !ok {
		var err error
		if r, err = w.WiFi.Radio(info.Name); err != nil {
			w.reportMissing("radio:"+info.Name, "what the radio of "+info.Name+" can do can't be read", err)
			return c
		}
		w.radios[info.Name] = r
	}
	c.Bands, c.Monitor = r.Bands, r.Monitor
	return c
}

// tellCapabilities passes caps on when they differ from the last told.
func (w *LinkWatch) tellCapabilities(caps []wire.Capability) {
	if w.Capabilities == nil {
		return
	}
	if caps == nil {
		caps = []wire.Capability{}
	}
	slices.SortFunc(caps, func(a, b wire.Capability) int { return strings.Compare(a.Iface, b.Iface) })
	if w.lastCaps != nil && slices.EqualFunc(caps, w.lastCaps, sameCapability) {
		return
	}
	w.lastCaps = caps
	w.Capabilities(slices.Clone(caps))
}

func sameCapability(a, b wire.Capability) bool {
	return a.Iface == b.Iface && a.Wireless == b.Wireless && a.Monitor == b.Monitor && a.VLAN == b.VLAN && slices.Equal(a.Bands, b.Bands)
}

// weakDBm is the signal below which a link is weak: the site's, else this
// watch's own.
func (w *LinkWatch) weakDBm() int {
	if w.Settings != nil {
		if v := w.Settings().Thresholds.WeakDBm; v != 0 {
			return v
		}
	}
	return w.WeakDBm
}

// summarise emits each interface's minute of numbers, and starts the next.
func (w *LinkWatch) summarise(emit func(wire.Item), seen map[string]*watched) {
	for name, iw := range seen {
		for _, m := range []struct {
			metric string
			s      *samples
		}{
			{"wifi.rssi_dbm", &iw.rssi}, {"wifi.tx_mbps", &iw.tx}, {"wifi.rx_mbps", &iw.rx},
			{"wifi.retries", &iw.retries}, {"wired.speed_mbps", &iw.speed},
		} {
			if m.s.n > 0 {
				emit(m.s.item(m.metric, "", name))
			}
			*m.s = samples{}
		}
	}
}

// reportMissing logs once that something can't be read here.
func (w *LinkWatch) reportMissing(what, msg string, err error) {
	w.mu.Lock()
	seen := w.missing[what]
	w.missing[what] = true
	w.mu.Unlock()
	if !seen {
		w.Log.Warn(msg, "err", err)
	}
}
