package wifi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	mwifi "github.com/mdlayher/wifi"
)

// Open opens the kernel's nl80211. It fails where the kernel has none, or
// this process may not use it.
func Open() (Reader, error) {
	c, err := mwifi.New()
	if err != nil {
		return nil, fmt.Errorf("%w: nl80211 can't be opened: %w", ErrUnsupported, err)
	}
	return nl{c: c}, nil
}

type nl struct{ c *mwifi.Client }

func (n nl) Close() error { return n.c.Close() }

func (n nl) Interfaces() ([]string, error) {
	ifis, err := n.c.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ifi := range ifis {
		if ifi.Name != "" && ifi.Type == mwifi.InterfaceTypeStation {
			out = append(out, ifi.Name)
		}
	}
	return out, nil
}

func (n nl) Radio(name string) (Radio, error) {
	ifi, err := n.find(name)
	if err != nil {
		return Radio{}, err
	}
	phys, err := n.c.PHYs()
	if err != nil {
		return Radio{}, err
	}
	for _, p := range phys {
		if p.Index != ifi.PHY {
			continue
		}
		r := Radio{Iface: name, Monitor: slices.Contains(p.SupportedIftypes, mwifi.InterfaceTypeMonitor)}
		for _, b := range p.BandAttributes {
			for _, f := range b.FrequencyAttributes {
				if band := Band(f.Frequency); band != "" && !f.Disabled && !slices.Contains(r.Bands, band) {
					r.Bands = append(r.Bands, band)
				}
			}
		}
		slices.SortFunc(r.Bands, func(a, b string) int { return bandOrder(a) - bandOrder(b) })
		return r, nil
	}
	return Radio{}, fmt.Errorf("the radio %s belongs to can't be found", name)
}

func (n nl) find(name string) (*mwifi.Interface, error) {
	ifis, err := n.c.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, ifi := range ifis {
		if ifi.Name == name {
			return ifi, nil
		}
	}
	return nil, fmt.Errorf("%s is not a Wi-Fi interface", name)
}

func (n nl) AccessPoints(name string) ([]AP, error) {
	ifi, err := n.find(name)
	if err != nil {
		return nil, err
	}
	bsss, err := n.c.AccessPoints(ifi)
	if err != nil {
		return nil, err
	}
	out := make([]AP, 0, len(bsss))
	for _, b := range bsss {
		akms := make([]uint32, 0, len(b.RSN.AKMs))
		for _, a := range b.RSN.AKMs {
			akms = append(akms, uint32(a))
		}
		out = append(out, AP{
			SSID: SSID(b.SSID), BSSID: b.BSSID.String(), FreqMHz: b.Frequency,
			SignalDBm: int(b.Signal / 100), Age: b.LastSeen,
			Security: Classify(b.RSN.IsInitialized(), akms, b.RSN.Capabilities),
		})
	}
	return out, nil
}

func (n nl) Scan(ctx context.Context, name string) error {
	ifi, err := n.find(name)
	if err != nil {
		return err
	}
	return triggerScan(ctx, ifi.Index)
}

func (n nl) Station(name string) (Station, error) {
	ifi, err := n.find(name)
	if err != nil {
		return Station{}, err
	}
	st := Station{Iface: name}

	// Not associated is an answer, not a failure: the kernel says so with
	// "not found".
	bss, err := n.c.BSS(ifi)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return st, nil
	case err != nil:
		return Station{}, err
	}
	st.Associated = bss.Status == mwifi.BSSStatusAssociated || bss.Status == mwifi.BSSStatusIBSSJoined
	if !st.Associated {
		return Station{Iface: name}, nil
	}
	st.SSID, st.BSSID, st.FreqMHz = SSID(bss.SSID), bss.BSSID.String(), bss.Frequency

	infos, err := n.c.StationInfo(ifi)
	if err != nil {
		return Station{}, err
	}
	for _, si := range infos {
		if si.HardwareAddr.String() != st.BSSID && len(infos) > 1 {
			continue
		}
		st.SignalDBm = si.SignalAverage
		if st.SignalDBm == 0 {
			st.SignalDBm = si.Signal
		}
		st.TxMbps = float64(si.TransmitBitrate) / 1e6
		st.RxMbps = float64(si.ReceiveBitrate) / 1e6
		st.Retries = si.TransmitRetries
		break
	}
	return st, nil
}
