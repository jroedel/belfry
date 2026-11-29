package netconf

import "fmt"

// VLANName is the name AddVLAN gives parent's subinterface for id:
// eth0.20, as Linux names one, or vlan20.<parent's first letters> when
// that would be longer than an interface name may be (15 bytes).
func VLANName(parent string, id int) string {
	name := fmt.Sprintf("%s.%d", parent, id)
	if len(name) <= 15 {
		return name
	}
	short := fmt.Sprintf("vlan%d.", id)
	return short + parent[:15-len(short)]
}
