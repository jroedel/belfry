package consoleapp

import (
	"encoding/json/jsontext"
	"slices"
	"testing"
)

func TestFields(t *testing.T) {
	got := fields(jsontext.Value(`{"ssid":"HOME-MAIN","channel":36,"dns":["192.0.2.1","192.0.2.2"],"pmf":true}`))
	want := []field{{"channel", "36"}, {"dns", "192.0.2.1, 192.0.2.2"}, {"pmf", "true"}, {"ssid", "HOME-MAIN"}}
	if !slices.Equal(got, want) {
		t.Errorf("fields = %v; want %v", got, want)
	}

	if got := fields(jsontext.Value(`"not an object"`)); len(got) != 1 || got[0].Key != "" {
		t.Errorf("a non-object = %v", got)
	}
}

func TestTabulateLeadsWithAnAccessPointsNames(t *testing.T) {
	got := tabulate(jsontext.Value(`[{"vendor":"x","signal_dbm":-61,"ssid":"HOME-MAIN"},{"ssid":"GUEST","bssid":"00:00:5e:00:53:2a"}]`))

	if want := []string{"ssid", "bssid", "signal_dbm", "vendor"}; !slices.Equal(got.Columns, want) {
		t.Errorf("columns = %v; want %v", got.Columns, want)
	}
	if len(got.Rows) != 2 || got.Rows[1][1] != "00:00:5e:00:53:2a" || got.Rows[1][2] != "" {
		t.Errorf("rows = %v", got.Rows)
	}
}
