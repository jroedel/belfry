package sentinel

import (
	"context"
	"encoding/json/v2"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/wifi"
)

// ScanWatch is the scan reader (docs/04, R7): every five minutes, what each
// Wi-Fi radio hears.
//
// It reads the scan results the kernel already keeps first: on a machine
// where NetworkManager or wpa_supplicant runs, they scan regularly, and
// reading what they heard puts nothing on the air. Only when nothing heard
// is fresher than Fresh does it ask for a scan itself, which sends probe
// requests, as any client does. docs/04's "passive scan where the driver
// allows" is that: no scan of its own while someone else's will do.
type ScanWatch struct {
	Log  *slog.Logger
	WiFi wifi.Reader

	// Only limits the radios scanned, by name, as for LinkWatch.
	Only []string

	// Every is how often (5 minutes); Fresh is how recent what the kernel
	// kept must be to send it without scanning (Every); First is the wait
	// before the first scan (30 s, so the link is up first).
	Every, Fresh, First time.Duration

	// ScanTimeout bounds a scan of its own (15 s).
	ScanTimeout time.Duration

	// Asked rings for a scan now (scan.now). That one always scans rather
	// than send what the kernel kept, and ends with a scan.ran event, so
	// what it heard goes to belfry within seconds.
	Asked *Bell

	mu      sync.Mutex
	missing map[string]bool
}

// scannedAP is one access point in a scan item (docs/05).
type scannedAP struct {
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid"`
	Band      string `json:"band,omitempty"`
	Channel   int    `json:"channel,omitempty"`
	FreqMHz   int    `json:"freq_mhz"`
	SignalDBm int    `json:"signal_dbm"`
	Security  string `json:"security"`
	FT        bool   `json:"ft,omitempty"`
	PMF       string `json:"pmf"`
	AgeS      int    `json:"age_s"`
}

func (w *ScanWatch) Name() string { return "scan" }

func (w *ScanWatch) defaults() {
	if w.Every <= 0 {
		w.Every = 5 * time.Minute
	}
	if w.Fresh <= 0 {
		w.Fresh = w.Every
	}
	if w.First <= 0 {
		w.First = 30 * time.Second
	}
	if w.ScanTimeout <= 0 {
		w.ScanTimeout = 15 * time.Second
	}
	if w.missing == nil {
		w.missing = map[string]bool{}
	}
}

// Run scans until ctx ends.
func (w *ScanWatch) Run(ctx context.Context, emit func(wire.Item)) error {
	w.defaults()
	if w.WiFi == nil {
		w.reportMissing("wifi", "Wi-Fi can't be read here; nothing is scanned", nil)
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-w.Asked.Rung():
				w.ran(emit, 0)
			}
		}
	}

	timer := time.NewTimer(w.First)
	defer timer.Stop()
	for {
		asked := false
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		case <-w.Asked.Rung():
			asked = true
		}
		n := w.scanAll(ctx, emit, asked)
		if asked && ctx.Err() == nil {
			w.ran(emit, n)
		}
		timer.Reset(w.Every)
	}
}

// ran says a scan asked for is over and how many radios it sent; none,
// where nothing can be scanned, still answers.
func (w *ScanWatch) ran(emit func(wire.Item), radios int) {
	body, _ := json.Marshal(map[string]int{"radios": radios})
	emit(wire.Item{Kind: wire.KindEvent.String(), Type: "scan.ran", Body: body})
}

// scanAll sends a scan item for each radio, scanning anew where what the
// kernel kept is stale, or everywhere with force, and returns how many it
// sent.
func (w *ScanWatch) scanAll(ctx context.Context, emit func(wire.Item), force bool) int {
	radios, err := w.WiFi.Interfaces()
	if err != nil {
		w.reportMissing("interfaces", "the Wi-Fi interfaces can't be listed; nothing is scanned", err)
		return 0
	}
	n := 0
	for _, name := range radios {
		if len(w.Only) > 0 && !slices.Contains(w.Only, name) {
			continue
		}
		if item, ok := w.scan(ctx, name, force); ok {
			emit(item)
			n++
		}
	}
	return n
}

// scan is one radio's scan item: what the kernel kept, if fresh enough,
// and otherwise the result of a scan of its own.
func (w *ScanWatch) scan(ctx context.Context, name string, force bool) (wire.Item, bool) {
	aps, err := w.WiFi.AccessPoints(name)
	if err != nil {
		w.reportMissing("aps:"+name, "what "+name+" heard can't be read", err)
		return wire.Item{}, false
	}
	failed := false
	if force || !w.fresh(aps) {
		began := time.Now()
		sctx, cancel := context.WithTimeout(ctx, w.ScanTimeout)
		err := w.WiFi.Scan(sctx, name)
		cancel()
		switch {
		case err != nil:
			failed = true
			if ctx.Err() == nil {
				w.Log.Warn("a scan didn't finish; what was last heard is sent", "iface", name, "err", err)
			}
		default:
			if aps, err = w.WiFi.AccessPoints(name); err != nil {
				return wire.Item{}, false
			}
			if w.heardNothing(name, aps, time.Since(began)) {
				failed = true
				w.reportMissing("deaf:"+name, "a scan on "+name+" heard nothing, not even the network it is "+
					"associated with, so its scans aren't sent: the radio's driver may not be scanning for "+
					"every network", nil)
			}
		}
	}

	out := make([]scannedAP, 0, len(aps))
	for _, ap := range aps {
		// What wasn't heard for two rounds has gone, or moved out of reach.
		if ap.Age > 2*w.Every {
			continue
		}
		out = append(out, scannedAP{
			SSID: ap.SSID, BSSID: ap.BSSID, FreqMHz: ap.FreqMHz,
			Band: wifi.Band(ap.FreqMHz), Channel: wifi.Channel(ap.FreqMHz),
			SignalDBm: ap.SignalDBm, Security: ap.Kind, FT: ap.FT, PMF: ap.PMF,
			AgeS: int(ap.Age.Seconds()),
		})
	}
	// A scan that failed with nothing recent to fall back on heard nothing
	// because it didn't listen, which is not the same as a quiet room: an
	// empty list would tell belfry no network is there. Send nothing; the
	// warning above is in the sentinel's journal (a radio blocked by
	// rfkill, or an interface that is down).
	if failed && len(out) == 0 {
		return wire.Item{}, false
	}
	slices.SortFunc(out, func(a, b scannedAP) int { return b.SignalDBm - a.SignalDBm })

	body, err := json.Marshal(out)
	if err != nil {
		return wire.Item{}, false
	}
	return wire.Item{Kind: wire.KindScan.String(), Iface: name, APs: body}, true
}

// heardNothing reports whether a scan of its own, which took took, added
// nothing while name is associated with a network: nothing in aps was heard
// during it. A radio associated with an access point hears it, so that scan
// didn't listen, and its empty list isn't a quiet room. Sent as one, it
// would tell belfry every declared network had gone (#75). A radio that is
// associated with nothing may be in a quiet room, and its empty list is
// sent.
func (w *ScanWatch) heardNothing(name string, aps []wifi.AP, took time.Duration) bool {
	// A second's slack for the kernel's "last seen", which is counted from
	// when the frame arrived, not when the scan ended.
	if slices.ContainsFunc(aps, func(ap wifi.AP) bool { return ap.Age <= took+time.Second }) {
		return false
	}
	st, err := w.WiFi.Station(name)
	return err == nil && st.Associated
}

// fresh reports whether anything in aps was heard within Fresh.
func (w *ScanWatch) fresh(aps []wifi.AP) bool {
	return slices.ContainsFunc(aps, func(ap wifi.AP) bool { return ap.Age <= w.Fresh })
}

func (w *ScanWatch) reportMissing(what, msg string, err error) {
	w.mu.Lock()
	seen := w.missing[what]
	w.missing[what] = true
	w.mu.Unlock()
	if !seen {
		w.Log.Warn(msg, "err", err)
	}
}
