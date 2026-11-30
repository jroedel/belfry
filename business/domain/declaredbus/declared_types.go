package declaredbus

import "fmt"

// Part is one part of the declared state (docs/06, "The declared state").
// Its zero value names no part. Milestone 6 has the parts sentinels can
// check passively; VLANs and reachability came with segmentation, the
// port with port listen, and known devices arrive with monitor mode.
type Part struct{ value string }

var parts = make(map[string]Part)

var (
	// PartSentinels is where each sentinel is placed.
	PartSentinels = newPart("sentinels")
	// PartLinks is what each sentinel interface should be attached to.
	PartLinks = newPart("links")
	// PartNetworks is the networks the site broadcasts.
	PartNetworks = newPart("networks")
	// PartNeighbours is network names that are fine to hear.
	PartNeighbours = newPart("neighbours")
	// PartThresholds is what counts as weak, slow or lossy at this site.
	PartThresholds = newPart("thresholds")
	// PartVLANs is the VLANs on sentinels' trunk ports.
	PartVLANs = newPart("vlans")
	// PartReachability is what must and must not be reachable from each.
	PartReachability = newPart("reachability")
	// PartPort is what each wired sentinel interface should hear on its
	// port.
	PartPort = newPart("port")
)

func newPart(value string) Part {
	p := Part{value: value}
	parts[value] = p
	return p
}

func (p Part) String() string               { return p.value }
func (p Part) Equal(other Part) bool        { return p == other }
func (p Part) IsZero() bool                 { return p.value == "" }
func (p Part) MarshalText() ([]byte, error) { return []byte(p.value), nil }
func (p *Part) UnmarshalText(data []byte) error {
	parsed, err := ParsePart(string(data))
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

// ParsePart reads a part from its name.
func ParsePart(value string) (Part, error) {
	p, ok := parts[value]
	if !ok {
		return Part{}, fmt.Errorf("%q is not a part of the declared state", value)
	}
	return p, nil
}

// MustParsePart is ParsePart for names known to be good.
func MustParsePart(value string) Part {
	p, err := ParsePart(value)
	if err != nil {
		panic(err)
	}
	return p
}
