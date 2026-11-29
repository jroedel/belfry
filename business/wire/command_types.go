package wire

import "fmt"

// CommandKind is what a command asks of a sentinel (docs/05, "Commands").
// Each arrives with the pull request that makes a sentinel able to do it; a
// sentinel refuses a kind it doesn't know, which is what an older sentinel
// does with a newer belfry's command.
type CommandKind struct{ value string }

var commandKinds = make(map[string]CommandKind)

var (
	// CommandSettings carries the site's settings whole, as Settings.
	CommandSettings = newCommandKind("settings.update")
	// CommandUninstall asks the sentinel to remove itself from its machine.
	// It answers done before it goes, and belfry retires it then.
	CommandUninstall = newCommandKind("sentinel.uninstall")
	// CommandUpdateCheck asks the sentinel to look for a newer release now
	// rather than at its next check (docs/11).
	CommandUpdateCheck = newCommandKind("update.check")
	// CommandStanceSet starts a stance, or replaces the one running, as
	// StanceSet. Its id is "stance-<stance id>".
	CommandStanceSet = newCommandKind("stance.set")
	// CommandStanceStop ends a stance now, as StanceStop. Its id is
	// "stop-<stance id>".
	CommandStanceStop = newCommandKind("stance.stop")
	// CommandCheckNow runs a round of the probes at once, on the passive
	// link and over a connect stance's, and CommandScanNow a scan of every
	// radio. Neither has a body. Each answers done once started; what it
	// finds follows as items, ended by a check.ran or scan.ran event.
	CommandCheckNow = newCommandKind("check.now")
	CommandScanNow  = newCommandKind("scan.now")
	// CommandPlaceTag tells a walkabout where its sentinel is now, as
	// PlaceTag: from then on, its samples carry the tag. Its id is
	// "tag-<run>-<tag>", "-none" for no place, and is answered done.
	CommandPlaceTag = newCommandKind("place.tag")
)

func newCommandKind(value string) CommandKind {
	k := CommandKind{value: value}
	commandKinds[value] = k
	return k
}

func (k CommandKind) String() string               { return k.value }
func (k CommandKind) Equal(other CommandKind) bool { return k == other }
func (k CommandKind) IsZero() bool                 { return k.value == "" }
func (k CommandKind) MarshalText() ([]byte, error) { return []byte(k.value), nil }

// UnmarshalText keeps a kind this build doesn't know rather than failing the
// whole answer, so the sentinel can refuse that one command and do the rest.
// Such a kind is not zero, and equals no kind this build declares.
func (k *CommandKind) UnmarshalText(data []byte) error {
	if parsed, err := ParseCommandKind(string(data)); err == nil {
		*k = parsed
		return nil
	}
	*k = CommandKind{value: string(data)}
	return nil
}

// ParseCommandKind reads a command kind from its name.
func ParseCommandKind(value string) (CommandKind, error) {
	k, ok := commandKinds[value]
	if !ok {
		return CommandKind{}, fmt.Errorf("%q is not a command", value)
	}
	return k, nil
}

// MustParseCommandKind is ParseCommandKind for names known to be good.
func MustParseCommandKind(value string) CommandKind {
	k, err := ParseCommandKind(value)
	if err != nil {
		panic(err)
	}
	return k
}

// Outcome is how a sentinel answers a command (docs/05, "Commands").
type Outcome struct{ value string }

var outcomes = make(map[string]Outcome)

var (
	// OutcomeAccepted: started, and a later ack will say how it ended.
	OutcomeAccepted = newOutcome("accepted")
	// OutcomeRefused: not done, with the reason why.
	OutcomeRefused = newOutcome("refused")
	// OutcomeDone: finished.
	OutcomeDone = newOutcome("done")
)

func newOutcome(value string) Outcome {
	o := Outcome{value: value}
	outcomes[value] = o
	return o
}

func (o Outcome) String() string               { return o.value }
func (o Outcome) Equal(other Outcome) bool     { return o == other }
func (o Outcome) IsZero() bool                 { return o.value == "" }
func (o Outcome) MarshalText() ([]byte, error) { return []byte(o.value), nil }
func (o *Outcome) UnmarshalText(data []byte) error {
	parsed, err := ParseOutcome(string(data))
	if err != nil {
		return err
	}
	*o = parsed
	return nil
}

// ParseOutcome reads an outcome from its name.
func ParseOutcome(value string) (Outcome, error) {
	o, ok := outcomes[value]
	if !ok {
		return Outcome{}, fmt.Errorf("%q is not an outcome", value)
	}
	return o, nil
}

// MustParseOutcome is ParseOutcome for names known to be good.
func MustParseOutcome(value string) Outcome {
	o, err := ParseOutcome(value)
	if err != nil {
		panic(err)
	}
	return o
}
