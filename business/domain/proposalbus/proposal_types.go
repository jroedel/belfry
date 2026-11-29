package proposalbus

import "fmt"

// Kind is what a proposal asks for (docs/08, "Proposal tools").
type Kind struct{ value string }

var kinds = make(map[string]Kind)

var (
	// KindStance switches a sentinel to a stance: a walkabout, or a
	// connect or a join loop beyond what Claude may do directly.
	KindStance = newKind("stance")
	// KindStop ends a stance a person or an approval started.
	KindStop = newKind("stop")
	// KindDeclared is a new version of the site's declared state.
	KindDeclared = newKind("declared")
	// KindSettings changes the site's probe targets or alert rules.
	KindSettings = newKind("settings")
	// KindPlaces adds names to the site's places, for walkabouts.
	KindPlaces = newKind("places")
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
		return Kind{}, fmt.Errorf("%q is not a kind of proposal", value)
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

// State is where a proposal is in its life (docs/08, "A proposal's life").
type State struct{ value string }

var states = make(map[string]State)

var (
	// StateProposed waits for an admin.
	StateProposed = newState("proposed")
	// StateApplied was approved and sent to the sentinel, whose stance
	// still runs.
	StateApplied = newState("applied")
	// StateFinished was applied, and is over: its stance ended.
	StateFinished = newState("finished")
	// StateFailed was applied, and the sentinel refused it.
	StateFailed = newState("failed")
	// StateDeclined was declined by an admin, with a note.
	StateDeclined = newState("declined")
	// StateExpired wasn't decided within 24 hours, or was overtaken.
	StateExpired = newState("expired")
)

func newState(value string) State {
	s := State{value: value}
	states[value] = s
	return s
}

func (s State) String() string               { return s.value }
func (s State) Equal(other State) bool       { return s == other }
func (s State) IsZero() bool                 { return s.value == "" }
func (s State) MarshalText() ([]byte, error) { return []byte(s.value), nil }
func (s *State) UnmarshalText(data []byte) error {
	parsed, err := ParseState(string(data))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// ParseState reads a state from its name.
func ParseState(value string) (State, error) {
	s, ok := states[value]
	if !ok {
		return State{}, fmt.Errorf("%q is not a proposal's state", value)
	}
	return s, nil
}

// MustParseState is ParseState for names known to be good.
func MustParseState(value string) State {
	s, err := ParseState(value)
	if err != nil {
		panic(err)
	}
	return s
}
