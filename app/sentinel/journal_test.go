package sentinel

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

func TestJournalEntriesBecomeItems(t *testing.T) {
	for _, tc := range []struct {
		name, line   string
		keep         bool
		source, text string
		event        string
	}{
		{"a kernel line about the radio",
			`{"MESSAGE":"brcmfmac: brcmf_sdio_bus_rxctl: resumed on timeout","_TRANSPORT":"kernel","__REALTIME_TIMESTAMP":"1795856400000000"}`,
			true, "kernel", "brcmfmac: brcmf_sdio_bus_rxctl: resumed on timeout", ""},
		{"a kernel line about something else",
			`{"MESSAGE":"EXT4-fs (mmcblk0p2): mounted filesystem","_TRANSPORT":"kernel"}`,
			false, "", "", ""},
		{"wpa_supplicant",
			`{"MESSAGE":"wlan0: CTRL-EVENT-DISCONNECTED bssid=00:00:5e:00:53:1a reason=3","_TRANSPORT":"stdout","_SYSTEMD_UNIT":"wpa_supplicant.service","SYSLOG_IDENTIFIER":"wpa_supplicant"}`,
			true, "wpa_supplicant", "wlan0: CTRL-EVENT-DISCONNECTED bssid=00:00:5e:00:53:1a reason=3", ""},
		{"a firmware error",
			`{"MESSAGE":"brcmf_fw_crashed: Firmware has halted or crashed","_TRANSPORT":"kernel"}`,
			true, "kernel", "brcmf_fw_crashed: Firmware has halted or crashed", "log.firmware_error"},
		{"a driver reset",
			`{"MESSAGE":"r8152 2-1:1.0 eth0: Tx timeout, resetting the device","_TRANSPORT":"kernel"}`,
			true, "kernel", "r8152 2-1:1.0 eth0: Tx timeout, resetting the device", "log.driver_reset"},
		{"a message that isn't UTF-8",
			`{"MESSAGE":[119,108,97,110,48,58,32,255,32,108,105,110,107,32,100,111,119,110],"_TRANSPORT":"kernel"}`,
			true, "kernel", "wlan0: ? link down", ""},
		{"not JSON", `not json`, false, "", "", ""},
	} {
		items, ok := journalItems([]byte(tc.line))
		if ok != tc.keep {
			t.Errorf("%s: kept %v", tc.name, ok)
			continue
		}
		if !ok {
			continue
		}
		if items[0].Kind != "log" || items[0].Source != tc.source || items[0].Line != tc.text {
			t.Errorf("%s: log item %+v", tc.name, items[0])
		}
		switch {
		case tc.event == "" && len(items) != 1:
			t.Errorf("%s: events %+v; want none", tc.name, items[1:])
		case tc.event != "" && (len(items) != 2 || items[1].Type != tc.event):
			t.Errorf("%s: items %+v; want a %s", tc.name, items, tc.event)
		}
	}

	items, _ := journalItems([]byte(`{"MESSAGE":"wlan0: link up","_TRANSPORT":"kernel","__REALTIME_TIMESTAMP":"1795856400000000"}`))
	if !items[0].At.Equal(time.UnixMicro(1795856400000000)) {
		t.Errorf("at = %v; want the journal's time", items[0].At)
	}

	long, _ := journalItems([]byte(`{"MESSAGE":"wlan0: ` + strings.Repeat("x", 5000) + `","_TRANSPORT":"kernel"}`))
	if len(long[0].Line) != maxLine {
		t.Errorf("a long line is %d bytes; want it cut at %d", len(long[0].Line), maxLine)
	}
}

// A driver printing in a loop is capped, and what was dropped is counted.
func TestTheJournalIsCappedAMinute(t *testing.T) {
	w := &JournalWatch{Log: slog.New(slog.DiscardHandler), MaxPerMinute: 3}
	w.defaults()

	var lines strings.Builder
	for range 5 {
		lines.WriteString(`{"MESSAGE":"wlan0: link down","_TRANSPORT":"kernel"}` + "\n")
	}
	var got []wire.Item
	w.read(strings.NewReader(lines.String()), func(it wire.Item) { got = append(got, it) })
	if len(got) != 3 || w.dropped != 2 {
		t.Errorf("sent %d, dropped %d; want 3 and 2", len(got), w.dropped)
	}
}
