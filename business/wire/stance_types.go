package wire

import "fmt"

// Stance is what a sentinel is doing (docs/04, "Stances"). Passive is the
// only one without an end; every other is active, and ends by itself.
type Stance struct{ value string }

var stances = make(map[string]Stance)

var (
	StancePassive      = newStance("passive")
	StanceConnect      = newStance("connect")
	StanceJoinLoop     = newStance("join_loop")
	StanceWalkabout    = newStance("walkabout")
	StanceSegmentation = newStance("segmentation")
)

func newStance(value string) Stance {
	s := Stance{value: value}
	stances[value] = s
	return s
}

func (s Stance) String() string               { return s.value }
func (s Stance) Equal(other Stance) bool      { return s == other }
func (s Stance) IsZero() bool                 { return s.value == "" }
func (s Stance) MarshalText() ([]byte, error) { return []byte(s.value), nil }

// UnmarshalText keeps a stance this build doesn't know, as CommandKind
// does, so a sentinel can refuse a newer belfry's stance by name rather
// than fail to read the command.
func (s *Stance) UnmarshalText(data []byte) error {
	if parsed, err := ParseStance(string(data)); err == nil {
		*s = parsed
		return nil
	}
	*s = Stance{value: string(data)}
	return nil
}

// Known reports whether this build declares s.
func (s Stance) Known() bool {
	_, ok := stances[s.value]
	return ok
}

// ParseStance reads a stance from its name.
func ParseStance(value string) (Stance, error) {
	s, ok := stances[value]
	if !ok {
		return Stance{}, fmt.Errorf("%q is not a stance", value)
	}
	return s, nil
}

// MustParseStance is ParseStance for names known to be good.
func MustParseStance(value string) Stance {
	s, err := ParseStance(value)
	if err != nil {
		panic(err)
	}
	return s
}
