package declaredbus_test

import (
	"encoding/json/v2"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"uuid"

	"github.com/jroedel/belfry/business/domain/declaredbus"
)

var (
	hall   = uuid.MustParse("01a00000-0000-7000-8000-00000000000a")
	office = uuid.MustParse("01a00000-0000-7000-8000-00000000000b")
	ours   = []uuid.UUID{hall, office}
)

func TestEveryPartParses(t *testing.T) {
	for _, p := range []declaredbus.Part{declaredbus.PartSentinels, declaredbus.PartLinks, declaredbus.PartNetworks, declaredbus.PartNeighbours,
		declaredbus.PartThresholds, declaredbus.PartVLANs, declaredbus.PartReachability, declaredbus.PartPort} {
		if got, err := declaredbus.ParsePart(p.String()); err != nil || !got.Equal(p) {
			t.Errorf("ParsePart(%q) = %v, %v", p, got, err)
		}
	}
	if _, err := declaredbus.ParsePart("known_devices"); err == nil {
		t.Error("known_devices parsed; it isn't a part until monitor mode exists")
	}
}

func TestCheckNormalises(t *testing.T) {
	d, err := declaredbus.Check(declaredbus.Doc{
		Sentinels: []declaredbus.Placement{{Sentinel: hall, Place: "  upstairs hall, Wi-Fi "}, {Sentinel: office, Place: " "}},
		Links: []declaredbus.Link{
			{Sentinel: office, Iface: "eth0", Subnet: netip.MustParsePrefix("192.0.2.77/24"), Gateway: netip.MustParseAddr("192.0.2.1"), SpeedMbps: 1000, Duplex: "full"},
			{Sentinel: hall, Iface: "wlan0", SSID: "a-hall", Bands: []string{"5", "2.4", "5", ""}},
		},
		Networks: []declaredbus.Network{
			{SSID: "a-hall", Security: "wpa3-transition", PMF: "capable", FT: true, Channels: []int{36, 1, 36}},
			{SSID: "", Security: "wpa2-psk", PMF: "off"},
		},
		Neighbours: []string{" next-door", "next-door", "", "cafe-guest"},
	}, ours)
	if err != nil {
		t.Fatal(err)
	}

	if len(d.Sentinels) != 1 || d.Sentinels[0].Place != "upstairs hall, Wi-Fi" {
		t.Errorf("placements = %+v; want the one with a place, trimmed", d.Sentinels)
	}
	if d.Links[0].Sentinel != hall || !slices.Equal(d.Links[0].Bands, []string{"2.4", "5"}) {
		t.Errorf("links = %+v; want sorted by sentinel, bands in order without repeats", d.Links)
	}
	if d.Links[1].Subnet.String() != "192.0.2.0/24" {
		t.Errorf("subnet = %s; want it masked", d.Links[1].Subnet)
	}
	if d.Networks[0].SSID != "" || !slices.Equal(d.Networks[1].Channels, []int{1, 36}) {
		t.Errorf("networks = %+v; want the hidden one first, channels sorted once", d.Networks)
	}
	if !slices.Equal(d.Neighbours, []string{"cafe-guest", "next-door"}) {
		t.Errorf("neighbours = %q", d.Neighbours)
	}

	// It survives a trip through JSON, as a stored version must.
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var back declaredbus.Doc
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(declaredbus.Diff(d, back)) != 0 {
		t.Errorf("a version read back differs: %s", b)
	}
}

func TestCheckRefuses(t *testing.T) {
	net := func(n declaredbus.Network) declaredbus.Doc {
		return declaredbus.Doc{Networks: []declaredbus.Network{n}}
	}
	other := uuid.MustParse("01a00000-0000-7000-8000-00000000000f")

	for name, d := range map[string]declaredbus.Doc{
		"another site's sentinel":  {Links: []declaredbus.Link{{Sentinel: other, Iface: "eth0"}}},
		"a link with no interface": {Links: []declaredbus.Link{{Sentinel: hall}}},
		"one interface twice":      {Links: []declaredbus.Link{{Sentinel: hall, Iface: "eth0"}, {Sentinel: hall, Iface: "eth0"}}},
		"a gateway off the subnet": {Links: []declaredbus.Link{{Sentinel: hall, Iface: "eth0", Subnet: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("198.51.100.1")}}},
		"VLAN 4095":                {Links: []declaredbus.Link{{Sentinel: hall, Iface: "eth0", VLAN: 4095}}},
		"a band of 3":              {Links: []declaredbus.Link{{Sentinel: hall, Iface: "wlan0", Bands: []string{"3"}}}},
		"no security":              net(declaredbus.Network{SSID: "a-hall", PMF: "off"}),
		"wep":                      net(declaredbus.Network{SSID: "a-hall", Security: "wep", PMF: "off"}),
		"no pmf":                   net(declaredbus.Network{SSID: "a-hall", Security: "open"}),
		"channel 0":                net(declaredbus.Network{SSID: "a-hall", Security: "open", PMF: "off", Channels: []int{0}}),
		"a name of 33 bytes":       net(declaredbus.Network{SSID: "123456789012345678901234567890123", Security: "open", PMF: "off"}),
		"one network twice": {Networks: []declaredbus.Network{
			{SSID: "a-hall", Security: "open", PMF: "off"}, {SSID: "a-hall", Security: "owe", PMF: "required"}}},
		"ours and a neighbour's": {Networks: []declaredbus.Network{{SSID: "a-hall", Security: "open", PMF: "off"}}, Neighbours: []string{"a-hall"}},
		"a weak signal of −20":   {Thresholds: declaredbus.Thresholds{WeakDBm: -20}},
		"a negative slow DNS":    {Thresholds: declaredbus.Thresholds{DNSMS: -1}},
		"loss over 100%":         {Thresholds: declaredbus.Thresholds{GatewayLossPct: 101}},
	} {
		if _, err := declaredbus.Check(d, ours); !errors.Is(err, declaredbus.ErrInvalid) {
			t.Errorf("%s: err = %v; want ErrInvalid", name, err)
		}
	}
}

func TestThresholdsDefault(t *testing.T) {
	e := declaredbus.Thresholds{DNSMS: 400}.Effective()
	if e.DNSMS != 400 || e.WeakDBm != -75 || e.GatewayMS != declaredbus.DefaultThresholds.GatewayMS {
		t.Errorf("effective = %+v; want 400 ms DNS and the defaults elsewhere", e)
	}
}

func TestDiff(t *testing.T) {
	a := declaredbus.Doc{
		Links:      []declaredbus.Link{{Sentinel: hall, Iface: "wlan0", SSID: "a-hall", VLAN: 10}},
		Networks:   []declaredbus.Network{{SSID: "a-hall", Security: "wpa2-psk", PMF: "capable"}, {SSID: "a-guest", Security: "open", PMF: "off"}},
		Neighbours: []string{"next-door"},
	}
	b := declaredbus.Doc{
		Sentinels:  []declaredbus.Placement{{Sentinel: hall, Place: "upstairs hall"}},
		Links:      []declaredbus.Link{{Sentinel: hall, Iface: "wlan0", SSID: "a-hall", VLAN: 20}},
		Networks:   []declaredbus.Network{{SSID: "a-hall", Security: "wpa3-transition", PMF: "capable"}},
		Neighbours: []string{"cafe-guest"},
		Thresholds: declaredbus.Thresholds{WeakDBm: -70},
	}

	type change struct{ part, item, field, from, to string }
	var got []change
	for _, c := range declaredbus.Diff(a, b) {
		got = append(got, change{c.Part.String(), c.Item, c.Field, c.From, c.To})
	}
	want := []change{
		{"sentinels", "", "", "", "place upstairs hall"},
		{"links", "wlan0", "vlan", "10", "20"},
		{"networks", "a-hall", "security", "wpa2-psk", "wpa3-transition"},
		{"networks", "a-guest", "", "security open, fast roaming not offered, pmf off, bands any, channels auto", ""},
		{"neighbours", "cafe-guest", "", "", "a neighbour"},
		{"neighbours", "next-door", "", "a neighbour", ""},
		{"thresholds", "weak signal", "", "-75 dBm", "-70 dBm"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("diff =\n%v\nwant\n%v", got, want)
	}
	if len(declaredbus.Diff(b, b)) != 0 {
		t.Error("a version differs from itself")
	}
}
