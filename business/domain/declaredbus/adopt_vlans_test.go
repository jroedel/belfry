package declaredbus

import (
	"encoding/json/jsontext"
	"testing"
	"time"
	"uuid"
)

// A sentinel that had eth0.20 up is on a trunk carrying VLAN 20: adoption
// drafts the VLAN, with its subnet and gateway, and keeps one already
// declared as it was.
func TestAdoptionDraftsVLANsFromSubinterfaces(t *testing.T) {
	office := uuid.MustParse("01a00000-0000-7000-8000-00000000000b")
	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	row := func(iface, state string) LinkRow {
		return LinkRow{Sentinel: office, Iface: iface, At: now.Add(-48 * time.Hour), State: jsontext.Value(state)}
	}
	links := []LinkRow{
		row("eth0", `{"up":true,"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","speed_mbps":1000,"duplex":"full"}`),
		row("eth0.20", `{"up":true,"addresses":["198.51.100.10/24"],"gateway":"198.51.100.1","vlan":20}`),
		row("eth0.30", `{"up":true,"addresses":["203.0.113.10/24"],"vlan":30}`),
	}
	cur := Doc{VLANs: []VLAN{{Sentinel: office, Iface: "eth0", ID: 30, Name: "guests", Must: []Target{{Internet: true}}}}}

	doc, notes := draftFrom(cur, links, nil, nil, now)
	if len(doc.VLANs) != 2 {
		t.Fatalf("vlans = %+v", doc.VLANs)
	}
	var v20, v30 VLAN
	for _, v := range doc.VLANs {
		if v.ID == 20 {
			v20 = v
		} else {
			v30 = v
		}
	}
	if v20.Iface != "eth0" || v20.Subnet.String() != "198.51.100.0/24" || v20.Gateway.String() != "198.51.100.1" {
		t.Errorf("VLAN 20 = %+v", v20)
	}
	if v30.Name != "guests" || len(v30.Must) != 1 {
		t.Errorf("VLAN 30, already declared = %+v", v30)
	}
	seen := 0
	for _, n := range notes {
		if n.Part == PartVLANs {
			seen++
		}
	}
	if seen != 2 {
		t.Errorf("%d notes about VLANs; want one for each subinterface", seen)
	}
	if _, err := Check(doc, []uuid.UUID{office}); err != nil {
		t.Errorf("the draft doesn't check: %v", err)
	}
}
