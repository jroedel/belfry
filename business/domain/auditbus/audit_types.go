package auditbus

import "fmt"

// ActorKind is who made a change (docs/03, "The audit log"). Its zero value
// is unset, which Record refuses.
type ActorKind struct{ value string }

var actorKinds = make(map[string]ActorKind)

var (
	// ActorPerson is a signed-in person, through the console.
	ActorPerson = newActorKind("person")
	// ActorClaude is Claude, through an MCP key, on behalf of a person.
	ActorClaude = newActorKind("claude")
	// ActorSentinel is a sentinel acting on its own, such as reverting a
	// stance whose time ran out.
	ActorSentinel = newActorKind("sentinel")
	// ActorBelfry is belfry itself: retention, an expired session.
	ActorBelfry = newActorKind("belfry")
)

func newActorKind(value string) ActorKind {
	k := ActorKind{value: value}
	actorKinds[value] = k
	return k
}

func (ak ActorKind) String() string               { return ak.value }
func (ak ActorKind) Equal(other ActorKind) bool   { return ak == other }
func (ak ActorKind) IsZero() bool                 { return ak.value == "" }
func (ak ActorKind) MarshalText() ([]byte, error) { return []byte(ak.value), nil }
func (ak *ActorKind) UnmarshalText(data []byte) error {
	k, err := ParseActorKind(string(data))
	if err != nil {
		return err
	}
	*ak = k
	return nil
}

// ParseActorKind reads an actor kind from its name.
func ParseActorKind(value string) (ActorKind, error) {
	k, ok := actorKinds[value]
	if !ok {
		return ActorKind{}, fmt.Errorf("%q is not a kind of actor", value)
	}
	return k, nil
}

// MustParseActorKind is ParseActorKind for names known to be good.
func MustParseActorKind(value string) ActorKind {
	k, err := ParseActorKind(value)
	if err != nil {
		panic(err)
	}
	return k
}

// Verb is what a change did, from a fixed list (docs/03, "The audit log").
// A new kind of change adds its verb here. Its zero value is unset, which
// Record refuses.
type Verb struct{ value string }

var verbs = make(map[string]Verb)

var (
	OwnerBootstrap     = newVerb("owner.bootstrap")
	SiteCreate         = newVerb("site.create")
	SiteUpdate         = newVerb("site.update")
	SiteArchive        = newVerb("site.archive")
	MembershipGrant    = newVerb("membership.grant")
	MembershipChange   = newVerb("membership.change")
	MembershipRevoke   = newVerb("membership.revoke")
	InvitationCreate   = newVerb("invitation.create")
	InvitationWithdraw = newVerb("invitation.withdraw")
	SessionRevoke      = newVerb("session.revoke")
	KeyCreate          = newVerb("key.create")
	KeyRevoke          = newVerb("key.revoke")
	SentinelEnrol      = newVerb("sentinel.enrol")
	SentinelRetire     = newVerb("sentinel.retire")
	SentinelUninstall  = newVerb("sentinel.uninstall")
	EnrolmentCode      = newVerb("enrolment.code")
	StanceSwitch       = newVerb("stance.switch")
	StanceStop         = newVerb("stance.stop")
	StanceRevert       = newVerb("stance.revert")
	CredentialSet      = newVerb("credential.set")
	CredentialRemove   = newVerb("credential.remove")
	ProposalCreate     = newVerb("proposal.create")
	ProposalApprove    = newVerb("proposal.approve")
	ProposalDecline    = newVerb("proposal.decline")
	ProposalExpire     = newVerb("proposal.expire")
	SSHGrant           = newVerb("ssh.grant")
	SSHRevoke          = newVerb("ssh.revoke")
	DeclaredApprove    = newVerb("declared.approve")
	AlertRuleUpdate    = newVerb("alert_rule.update")
	AlertAcknowledge   = newVerb("alert.acknowledge")
)

func newVerb(value string) Verb {
	v := Verb{value: value}
	verbs[value] = v
	return v
}

func (v Verb) String() string               { return v.value }
func (v Verb) Equal(other Verb) bool        { return v == other }
func (v Verb) IsZero() bool                 { return v.value == "" }
func (v Verb) MarshalText() ([]byte, error) { return []byte(v.value), nil }
func (v *Verb) UnmarshalText(data []byte) error {
	parsed, err := ParseVerb(string(data))
	if err != nil {
		return err
	}
	*v = parsed
	return nil
}

// ParseVerb reads a verb from its name.
func ParseVerb(value string) (Verb, error) {
	v, ok := verbs[value]
	if !ok {
		return Verb{}, fmt.Errorf("%q is not an audit verb", value)
	}
	return v, nil
}

// MustParseVerb is ParseVerb for names known to be good.
func MustParseVerb(value string) Verb {
	v, err := ParseVerb(value)
	if err != nil {
		panic(err)
	}
	return v
}

// Verbs is every verb, for the audit screen's filter.
func Verbs() []Verb {
	out := make([]Verb, 0, len(verbs))
	for _, v := range verbs {
		out = append(out, v)
	}
	return out
}

// SecurityKind is what happened at the door (docs/03, "The audit log", last
// paragraph). Its zero value is unset, which RecordSecurity refuses.
type SecurityKind struct{ value string }

var securityKinds = make(map[string]SecurityKind)

var (
	SignInRequested = newSecurityKind("signin.requested")
	SignInOK        = newSecurityKind("signin.ok")
	SignInFailed    = newSecurityKind("signin.failed")
	SignInThrottled = newSecurityKind("signin.throttled")
	SignOut         = newSecurityKind("signout")
)

func newSecurityKind(value string) SecurityKind {
	k := SecurityKind{value: value}
	securityKinds[value] = k
	return k
}

func (sk SecurityKind) String() string                { return sk.value }
func (sk SecurityKind) Equal(other SecurityKind) bool { return sk == other }
func (sk SecurityKind) IsZero() bool                  { return sk.value == "" }
func (sk SecurityKind) MarshalText() ([]byte, error)  { return []byte(sk.value), nil }
func (sk *SecurityKind) UnmarshalText(data []byte) error {
	k, err := ParseSecurityKind(string(data))
	if err != nil {
		return err
	}
	*sk = k
	return nil
}

// ParseSecurityKind reads a security event's kind from its name.
func ParseSecurityKind(value string) (SecurityKind, error) {
	k, ok := securityKinds[value]
	if !ok {
		return SecurityKind{}, fmt.Errorf("%q is not a kind of security event", value)
	}
	return k, nil
}

// MustParseSecurityKind is ParseSecurityKind for names known to be good.
func MustParseSecurityKind(value string) SecurityKind {
	k, err := ParseSecurityKind(value)
	if err != nil {
		panic(err)
	}
	return k
}
