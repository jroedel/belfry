// Package wifi reads what a Wi-Fi interface is attached to, and what it
// hears: the station it is associated with, its signal and rates, and the
// access points a scan found.
//
// Linux reads it from the kernel's nl80211 through github.com/mdlayher/wifi.
// Elsewhere Open reports ErrUnsupported, and the caller says the ability is
// missing rather than pretending (belfry-architecture).
//
// This is a foundation leaf: it knows radios, not sentinels.
package wifi

import (
	"context"
	"errors"
	"strings"
)

// ErrUnsupported means this system has no Wi-Fi reader here.
var ErrUnsupported = errors.New("reading Wi-Fi is built for Linux only so far")

// Station is what a Wi-Fi interface is attached to, now.
type Station struct {
	Iface string

	// Associated is false while the interface is attached to nothing; the
	// rest is then empty.
	Associated bool

	// SSID is cleaned as an AP's is.
	SSID    string
	BSSID   string
	FreqMHz int

	// SignalDBm is the average signal of the station, in dBm.
	SignalDBm int

	// TxMbps and RxMbps are the current bitrates.
	TxMbps, RxMbps float64

	// Retries counts transmit retries since the interface associated; the
	// caller works out the change.
	Retries int
}

// Reader reads Wi-Fi interfaces.
type Reader interface {
	// Interfaces lists the interfaces that work as a client (station
	// mode), by name.
	Interfaces() ([]string, error)
	// Station reads what iface is attached to.
	Station(iface string) (Station, error)
	// AccessPoints lists what the radio's last scans heard, as the
	// kernel keeps it; whoever scanned, this process or another.
	AccessPoints(iface string) ([]AP, error)
	// Scan asks the radio to scan now. It sends probe requests, as any
	// client does; ctx bounds the wait for results.
	Scan(ctx context.Context, iface string) error
	// Radio reads what iface's radio can do. It doesn't change while the
	// radio is plugged in, so a caller may keep the answer.
	Radio(iface string) (Radio, error)
	Close() error
}

// Radio is what a Wi-Fi interface's radio can do.
type Radio struct {
	Iface string

	// Bands are the bands it has a channel it may use on, by the
	// regulatory rules it runs under: "2.4", "5", "6", in that order.
	Bands []string

	// Monitor is whether it can listen in monitor mode.
	Monitor bool
}

// SSID turns the bytes a radio heard as a network's name into text. An SSID
// is up to 32 bytes of anything (IEEE 802.11 doesn't promise UTF-8), and a
// hidden network sends either no name or, often, one NUL byte for each
// byte of its real name. Both of those reach whoever reads this package as
// a string, and both break what is usually done next: a JSON encoder that
// wants UTF-8 refuses the whole document, and Postgres can't keep a NUL in
// text or jsonb, so one hidden network in range once cost a sentinel every
// scan it sent. So NULs are dropped (a name of nothing but NULs is a hidden
// network, "") and bytes that aren't UTF-8 become U+FFFD. Nothing else is
// changed: other control characters are a name's own, and are escaped
// wherever they are shown.
func SSID(raw string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(raw, "\x00", ""), "\uFFFD")
}

// Band names the band of a frequency: "2.4", "5" or "6", or "" for none.
func Band(freqMHz int) string {
	switch {
	case freqMHz >= 2400 && freqMHz < 2500:
		return "2.4"
	case freqMHz >= 5150 && freqMHz < 5925:
		return "5"
	case freqMHz >= 5925 && freqMHz < 7125:
		return "6"
	}
	return ""
}

// bandOrder sorts bands by frequency.
func bandOrder(band string) int {
	switch band {
	case "2.4":
		return 0
	case "5":
		return 1
	}
	return 2
}

// Channel is the channel number of a frequency, or 0.
func Channel(freqMHz int) int {
	switch {
	case freqMHz == 2484:
		return 14
	case freqMHz >= 2412 && freqMHz <= 2472:
		return (freqMHz - 2407) / 5
	case freqMHz == 5935:
		return 2
	case freqMHz >= 5955 && freqMHz < 7125:
		return (freqMHz - 5950) / 5
	case freqMHz >= 5150 && freqMHz < 5925:
		return (freqMHz - 5000) / 5
	}
	return 0
}
