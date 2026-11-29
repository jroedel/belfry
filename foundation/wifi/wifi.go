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
)

// ErrUnsupported means this system has no Wi-Fi reader here.
var ErrUnsupported = errors.New("reading Wi-Fi is built for Linux only so far")

// Station is what a Wi-Fi interface is attached to, now.
type Station struct {
	Iface string

	// Associated is false while the interface is attached to nothing; the
	// rest is then empty.
	Associated bool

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
	Close() error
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
