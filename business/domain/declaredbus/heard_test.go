package declaredbus

import (
	"encoding/json/jsontext"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"
)

// Which sentinels are expected to hear a network decides whether not
// hearing it is drift (#96).
func TestANetworkIsHeardByTheSentinelsExpectedTo(t *testing.T) {
	var (
		hall   = uuid.MustParse("01a00000-0000-7000-8000-00000000000a")
		office = uuid.MustParse("01a00000-0000-7000-8000-00000000000b")
		now    = time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	)
	const (
		with    = `[{"ssid":"a-hall","security":"wpa3-sae","pmf":"required","signal_dbm":-60}]`
		wrong   = `[{"ssid":"a-hall","security":"open","pmf":"required","signal_dbm":-60}]`
		without = `[{"ssid":"next-door","security":"wpa2-psk","pmf":"capable","signal_dbm":-80}]`
	)
	// rounds is a radio's scans, five minutes apart, the last a minute ago.
	rounds := func(s uuid.UUID, iface string, aps ...string) []ScanRow {
		var out []ScanRow
		for i, a := range aps {
			out = append(out, ScanRow{Sentinel: s, Iface: iface, APs: jsontext.Value(a),
				At: now.Add(-time.Minute - time.Duration(len(aps)-1-i)*5*time.Minute)})
		}
		return out
	}
	drift := func(s uuid.UUID) string { return "heard by " + s.String() }

	tests := []struct {
		name    string
		heardBy []uuid.UUID
		scans   []ScanRow
		links   []LinkRow
		retired bool
		drift   []string
		// matches is the sentinels whose open drift would clear.
		matches []uuid.UUID
	}{
		{name: "nobody expected, never heard", scans: rounds(hall, "wlan0", without, without, without, without)},
		{name: "nobody expected, heard with the wrong security", scans: rounds(hall, "wlan0", without, without, wrong), drift: []string{"security"}},
		{name: "expected and not heard", heardBy: []uuid.UUID{hall}, scans: rounds(hall, "wlan0", without, without, without), drift: []string{drift(hall)}},
		{name: "expected and heard", heardBy: []uuid.UUID{hall}, scans: rounds(hall, "wlan0", with, with, with), matches: []uuid.UUID{hall}},
		{name: "another sentinel hearing it hides nothing", heardBy: []uuid.UUID{hall, office},
			scans: slices.Concat(rounds(hall, "wlan0", without, without, without), rounds(office, "wlan0", with, with, with)),
			drift: []string{drift(hall)}, matches: []uuid.UUID{office}},
		{name: "a sentinel not expected to hear it doesn't count", heardBy: []uuid.UUID{office},
			scans:   slices.Concat(rounds(hall, "wlan0", without, without, without), rounds(office, "wlan0", with, with, with)),
			matches: []uuid.UUID{office}},
		{name: "two rounds are too few", heardBy: []uuid.UUID{hall}, scans: rounds(hall, "wlan0", without, without)},
		{name: "three missed rounds after one that heard it", heardBy: []uuid.UUID{hall}, scans: rounds(hall, "wlan0", with, without, without, without)},
		{name: "one stray scan", heardBy: []uuid.UUID{hall}, scans: rounds(hall, "wlan0", without, without, without, with)},
		{name: "no scans", heardBy: []uuid.UUID{hall}},
		{name: "scans that lack their own network", heardBy: []uuid.UUID{hall}, scans: rounds(hall, "wlan0", without, without, without),
			links: []LinkRow{{Sentinel: hall, Iface: "wlan0", State: jsontext.Value(`{"up":true,"ssid":"a-guest"}`)}}},
		{name: "one of two radios hears it", heardBy: []uuid.UUID{hall},
			scans: slices.Concat(rounds(hall, "wlan0", with, with, with), rounds(hall, "wlan1", without, without, without)), matches: []uuid.UUID{hall}},
		{name: "a retired sentinel", heardBy: []uuid.UUID{hall}, retired: true, scans: rounds(hall, "wlan0", without, without, without)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := Doc{Networks: []Network{{SSID: "a-hall", Security: "wpa3-sae", PMF: "required", HeardBy: tt.heardBy}}, Neighbours: []string{"next-door"}}
			f := findings{evaluated: map[string]bool{}, declared: map[string]string{}}
			checkNetworks(&f, doc, tt.scans, tt.links, map[uuid.UUID]bool{hall: !tt.retired, office: true}, now)

			var got []string
			for _, d := range f.diffs {
				says := d.field
				if d.field == "heard" {
					says = drift(d.sentinel)
				}
				got = append(got, says)
			}
			if !slices.Equal(got, tt.drift) {
				t.Errorf("drift = %q; want %q", got, tt.drift)
			}
			for _, s := range []uuid.UUID{hall, office} {
				key := id(PartNetworks, s.String()+"/a-hall", "heard")
				if matches := f.evaluated[key] && !slices.Contains(got, drift(s)); matches != slices.Contains(tt.matches, s) {
					t.Errorf("%s matches = %t; want %t", s, matches, !matches)
				}
			}
		})
	}
}

// Adoption expects a network to be heard by the sentinels that hear it
// well, and offers the same for one declared before versions could say so.
func TestAdoptionSaysWhoHearsANetwork(t *testing.T) {
	var (
		hall   = uuid.MustParse("01a00000-0000-7000-8000-00000000000a")
		office = uuid.MustParse("01a00000-0000-7000-8000-00000000000b")
		now    = time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	)
	scans := []ScanRow{
		{Sentinel: hall, Iface: "wlan0", At: now, APs: jsontext.Value(`[{"ssid":"a-hall","security":"wpa3-sae","pmf":"required","signal_dbm":-50},{"ssid":"a-guest","security":"open","pmf":"off","signal_dbm":-50}]`)},
		{Sentinel: office, Iface: "wlan0", At: now, APs: jsontext.Value(`[{"ssid":"a-hall","security":"wpa3-sae","pmf":"required","signal_dbm":-85},{"ssid":"a-guest","security":"open","pmf":"off","signal_dbm":-60}]`)},
	}
	cur := Doc{Networks: []Network{
		{SSID: "a-hall", Security: "wpa2-psk", PMF: "off"},
		{SSID: "a-guest", Security: "open", PMF: "off", HeardBy: []uuid.UUID{hall}},
	}}

	doc, _ := draftFrom(cur, nil, scans, nil, now)
	doc, err := Check(doc, []uuid.UUID{hall, office})
	if err != nil {
		t.Fatal(err)
	}
	guest, main := doc.Networks[0], doc.Networks[1]
	if !slices.Equal(main.HeardBy, []uuid.UUID{hall}) || main.Security != "wpa2-psk" {
		t.Errorf("a-hall = %+v; want it as declared, heard by the one sentinel that hears it well", main)
	}
	if !slices.Equal(guest.HeardBy, []uuid.UUID{hall}) {
		t.Errorf("a-guest = %+v; want the sentinel declared kept, and no other added", guest)
	}
	if cur.Networks[0].HeardBy != nil {
		t.Error("drafting changed the current version")
	}

	fresh, _ := draftFrom(Doc{}, nil, scans, nil, now)
	fresh, err = Check(fresh, []uuid.UUID{hall, office})
	if err != nil || !slices.Equal(fresh.Networks[0].HeardBy, []uuid.UUID{hall, office}) {
		t.Errorf("a-guest drafted = %+v, %v; want both sentinels", fresh.Networks, err)
	}

	if _, err := Check(doc, []uuid.UUID{office}); err == nil || !strings.Contains(err.Error(), "isn't at this site") {
		t.Errorf("a network heard by another site's sentinel = %v; want it refused", err)
	}
}
