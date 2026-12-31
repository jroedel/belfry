package apiapp

import (
	"slices"
	"testing"
	"uuid"

	"github.com/jroedel/belfry/business/domain/declaredbus"
)

// A declared state read with declared_state and proposed back unedited
// declares the same: Claude edits the whole of it, so a field missing on
// either side would be taken out of the site's next version unasked.
func TestADeclaredStateProposedBackIsTheSame(t *testing.T) {
	hall := uuid.MustParse("01a00000-0000-7000-8000-00000000000a")
	doc, err := declaredbus.Check(declaredbus.Doc{
		Sentinels: []declaredbus.Placement{{Sentinel: hall, Place: "upstairs hall"}},
		Links:     []declaredbus.Link{{Sentinel: hall, Iface: "wlan0", SSID: "a-hall", Bands: []string{"5"}}},
		Networks: []declaredbus.Network{
			{SSID: "a-hall", Security: "wpa3-sae", PMF: "required", FT: true, Bands: []string{"5"}, Channels: []int{36}, HeardBy: []uuid.UUID{hall}},
			{SSID: "a-guest", Security: "open", PMF: "off"},
		},
		Neighbours: []string{"next-door"},
	}, []uuid.UUID{hall})
	if err != nil {
		t.Fatal(err)
	}

	back, err := docFrom(*toAppDeclared(doc))
	if err != nil {
		t.Fatal(err)
	}
	if changes := declaredbus.Diff(doc, back); len(changes) != 0 {
		t.Errorf("proposed back, it changes %+v", changes)
	}
	if n := back.Networks[1]; !slices.Equal(n.HeardBy, []uuid.UUID{hall}) {
		t.Errorf("a-hall = %+v; want it heard by the sentinel declared", n)
	}

	bad := toAppDeclared(doc)
	bad.Networks[1].HeardBy = []string{"a-hall"}
	if _, err := docFrom(*bad); err == nil {
		t.Error("a sentinel's name in heard_by was taken for an id")
	}
}
