package sentinel

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/wifi"
)

// WalkaboutStance samples a radio's link once a second while a person
// carries the sentinel about, and scans every 30 seconds (docs/04,
// "Walkabout"). Each sample and scan is a test item of the run, stamped
// with the place tag the person last tapped on their phone, which arrives
// as place.tag. belfry turns them into a table and a chart by place.
//
// It only reads: the radio stays attached as it was, so the sentinel's own
// link to belfry, and the passive checks, go on as before. A walkabout
// measures that link as the sentinel is carried from room to room.
type WalkaboutStance struct {
	Log *slog.Logger

	// WiFi reads the radio; one of its own, so a scan, which can take
	// seconds, holds up nothing else.
	WiFi wifi.Reader

	// Route finds the radio that carries the sentinel's link, which is
	// the one sampled unless the parameters name another.
	Route func() (netinfo.Route, error)

	// second is how long a sample's second is, and scanEvery how many
	// samples apart the scans are: 30 unless set. Tests make them short.
	second    time.Duration
	scanEvery int

	mu  sync.Mutex
	tag wire.PlaceTag
}

// scanTimeout bounds a walkabout's scan.
const scanTimeout = 10 * time.Second

// Check refuses a walkabout this sentinel can't run, before it is
// accepted (stance.go).
func (w *WalkaboutStance) Check(set wire.StanceSet) error {
	_, _, err := w.params(set)
	return err
}

func (w *WalkaboutStance) params(set wire.StanceSet) (wire.WalkaboutParams, string, error) {
	var p wire.WalkaboutParams
	if err := json.Unmarshal(set.Params, &p); err != nil {
		return p, "", fmt.Errorf("its parameters aren't what this sentinel version expects: %v", err)
	}
	if p.Run == "" {
		return p, "", errors.New("a walkabout names its test run")
	}
	if w.WiFi == nil {
		return p, "", errors.New("this sentinel can't read its Wi-Fi radios")
	}
	radios, err := w.WiFi.Interfaces()
	switch {
	case err != nil:
		return p, "", fmt.Errorf("the Wi-Fi radios can't be listed: %v", err)
	case len(radios) == 0:
		return p, "", errors.New("this sentinel has no Wi-Fi radio to sample")
	case p.Iface != "" && !slices.Contains(radios, p.Iface):
		return p, "", fmt.Errorf("%s is not a Wi-Fi radio here; it has %v", p.Iface, radios)
	case p.Iface != "":
		return p, p.Iface, nil
	}
	return p, w.linkRadio(radios), nil
}

// linkRadio is the radio that carries the sentinel's link, or else one
// attached to a network, or else the first.
func (w *WalkaboutStance) linkRadio(radios []string) string {
	if w.Route != nil {
		if r, err := w.Route(); err == nil && slices.Contains(radios, r.Iface) {
			return r.Iface
		}
	}
	for _, name := range radios {
		if st, err := w.WiFi.Station(name); err == nil && st.Associated {
			return name
		}
	}
	return radios[0]
}

// Tag is where the sentinel is now, from place.tag. The runner has
// checked that a walkabout runs, and that it is t's run.
func (w *WalkaboutStance) Tag(t wire.PlaceTag) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tag = t
}

// tagOf is the current tag's id for run, "" before the first.
func (w *WalkaboutStance) tagOf(run string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tag.Run != run {
		return ""
	}
	return w.tag.Tag
}

// Run samples until the stance ends, then sums up with test.finished.
func (w *WalkaboutStance) Run(ctx context.Context, set wire.StanceSet, emit func(wire.Item)) error {
	p, iface, err := w.params(set)
	if err != nil {
		return err
	}
	w.Log.Info("a walkabout started", "iface", iface, "until", set.Until)

	item := func(typ string, body any) wire.Item {
		b, _ := json.Marshal(body)
		return wire.Item{Kind: wire.KindTest.String(), Type: typ, Iface: iface, Run: p.Run, Stance: wire.StanceWalkabout.String(), Body: b}
	}

	var (
		samples, scans, unread int
		scanning               sync.WaitGroup
		busy                   = make(chan struct{}, 1)
		retries                = -1
	)
	defer func() {
		scanning.Wait()
		// An event, as a join loop's summary is: belfry finishes the run
		// on the event, not on a test item.
		end := item("test.finished", map[string]any{
			"run": p.Run, "iface": iface, "samples": samples, "scans": scans, "unread": unread,
		})
		end.Kind = wire.KindEvent.String()
		emit(end)
	}()

	tick := time.NewTicker(cmp.Or(w.second, time.Second))
	defer tick.Stop()
	every := cmp.Or(w.scanEvery, 30)
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		tag := w.tagOf(p.Run)

		st, err := w.WiFi.Station(iface)
		if err != nil {
			// A radio unplugged mid-walk: the walk goes on, and the
			// gaps say where.
			if unread++; unread == 1 {
				w.Log.Warn("a walkabout's radio can't be read", "iface", iface, "err", err)
			}
			continue
		}
		s := wire.WalkSample{Tag: tag, Associated: st.Associated}
		if st.Associated {
			s.SSID, s.BSSID, s.SignalDBm, s.TxMbps, s.RxMbps = st.SSID, st.BSSID, st.SignalDBm, st.TxMbps, st.RxMbps
			s.Band, s.Channel = wifi.Band(st.FreqMHz), wifi.Channel(st.FreqMHz)
			if retries >= 0 && st.Retries >= retries {
				s.Retries = st.Retries - retries
			}
			retries = st.Retries
		} else {
			retries = -1
		}
		emit(item("sample", s))
		samples++

		if n%every != every-1 {
			continue
		}
		// One scan at a time, beside the samples: a scan that runs long
		// is let finish rather than queued behind.
		select {
		case busy <- struct{}{}:
		default:
			continue
		}
		scanning.Go(func() {
			defer func() { <-busy }()
			if aps, ok := w.scan(ctx, iface); ok {
				emit(item("scan", wire.WalkScan{Tag: tag, APs: aps}))
				scans++
			}
		})
	}
}

// scan scans iface and returns what it heard, as a scan item has it.
func (w *WalkaboutStance) scan(ctx context.Context, iface string) ([]byte, bool) {
	sctx, cancel := context.WithTimeout(ctx, scanTimeout)
	err := w.WiFi.Scan(sctx, iface)
	cancel()
	if err != nil {
		return nil, false
	}
	aps, err := w.WiFi.AccessPoints(iface)
	if err != nil {
		return nil, false
	}
	out := make([]scannedAP, 0, len(aps))
	for _, ap := range aps {
		// What wasn't heard in this scan was heard somewhere else.
		if ap.Age > scanTimeout {
			continue
		}
		out = append(out, scannedAP{
			SSID: ap.SSID, BSSID: ap.BSSID, FreqMHz: ap.FreqMHz,
			Band: wifi.Band(ap.FreqMHz), Channel: wifi.Channel(ap.FreqMHz),
			SignalDBm: ap.SignalDBm, Security: ap.Kind, FT: ap.FT, PMF: ap.PMF,
			AgeS: int(ap.Age.Seconds()),
		})
	}
	slices.SortFunc(out, func(a, b scannedAP) int { return b.SignalDBm - a.SignalDBm })
	body, err := json.Marshal(out)
	return body, err == nil
}
