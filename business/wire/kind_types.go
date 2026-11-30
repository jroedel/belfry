package wire

import "fmt"

// Kind is what an Item reports (docs/05, "What is sent").
type Kind struct{ value string }

var kinds = make(map[string]Kind)

var (
	KindObservation = newKind("observation")
	KindEvent       = newKind("event")
	KindLog         = newKind("log")
	KindLink        = newKind("link")
	KindScan        = newKind("scan")
	KindTest        = newKind("test")

	// KindPort is a minute of what one wired interface heard on its port
	// (PortHeard).
	KindPort = newKind("port")
)

func newKind(value string) Kind {
	k := Kind{value: value}
	kinds[value] = k
	return k
}

func (k Kind) String() string               { return k.value }
func (k Kind) Equal(other Kind) bool        { return k == other }
func (k Kind) IsZero() bool                 { return k.value == "" }
func (k Kind) MarshalText() ([]byte, error) { return []byte(k.value), nil }
func (k *Kind) UnmarshalText(data []byte) error {
	parsed, err := ParseKind(string(data))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

// ParseKind reads a kind from its name.
func ParseKind(value string) (Kind, error) {
	k, ok := kinds[value]
	if !ok {
		return Kind{}, fmt.Errorf("%q is not an item kind", value)
	}
	return k, nil
}

// MustParseKind is ParseKind for names known to be good.
func MustParseKind(value string) Kind {
	k, err := ParseKind(value)
	if err != nil {
		panic(err)
	}
	return k
}
