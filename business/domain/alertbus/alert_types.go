package alertbus

import "fmt"

// Rule is which rule an alert came from (docs/07, "Rules").
type Rule struct{ value string }

var rules = make(map[string]Rule)

var (
	// RuleSentinelOffline: belfry said the sentinel is offline.
	RuleSentinelOffline = newRule("sentinel_offline")
	// RuleProbeFailing: a probe has been failing long enough.
	RuleProbeFailing = newRule("probe_failing")
	// RuleUpdateRolledBack: the sentinel rolled an update back.
	RuleUpdateRolledBack = newRule("update_rolled_back")
	// RuleJoinLoop: Wi-Fi joins keep failing.
	RuleJoinLoop = newRule("join_failure_loop")
	// RuleDrift: the site differs from its declared state, and has for a
	// while.
	RuleDrift = newRule("drift")
	// RuleWiredDegraded: a wired link is slower than declared, or at the
	// wrong duplex.
	RuleWiredDegraded = newRule("wired_degraded")
	// RuleStanceStuck: a sentinel still reports an active stance after
	// its end.
	RuleStanceStuck = newRule("stance_didnt_revert")
	// RuleSegmentation: a segmentation run found something reachable
	// that must not be, or the reverse. Urgent.
	RuleSegmentation = newRule("segmentation_broken")
	// RulePortTopology: BPDUs arrived on a port where none are
	// declared, or a second DHCP server answered on one.
	RulePortTopology = newRule("port_topology")
)

func newRule(value string) Rule {
	r := Rule{value: value}
	rules[value] = r
	return r
}

func (r Rule) String() string               { return r.value }
func (r Rule) Equal(other Rule) bool        { return r == other }
func (r Rule) IsZero() bool                 { return r.value == "" }
func (r Rule) MarshalText() ([]byte, error) { return []byte(r.value), nil }
func (r *Rule) UnmarshalText(data []byte) error {
	parsed, err := ParseRule(string(data))
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

// ParseRule reads a rule from its name.
func ParseRule(value string) (Rule, error) {
	r, ok := rules[value]
	if !ok {
		return Rule{}, fmt.Errorf("%q is not an alert rule", value)
	}
	return r, nil
}

// MustParseRule is ParseRule for names known to be good.
func MustParseRule(value string) Rule {
	r, err := ParseRule(value)
	if err != nil {
		panic(err)
	}
	return r
}

// State is where an alert is: open, acknowledged by a person (and still
// open), or cleared.
type State struct{ value string }

var states = make(map[string]State)

var (
	StateOpen         = newState("open")
	StateAcknowledged = newState("acknowledged")
	StateCleared      = newState("cleared")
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
		return State{}, fmt.Errorf("%q is not an alert state", value)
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
