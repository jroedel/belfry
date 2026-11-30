package apiapp

import (
	"context"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/business/wire"
)

// Proposals (docs/08, "Proposal tools"): what Claude asks a site's admins
// to do, and what came of it. Proposing is not acting: nothing changes
// until an admin approves in the console.

type proposedConnect struct {
	Network  string   `json:"network,omitempty" jsonschema:"the network's name; it may be one the site's declared state doesn't name, which is what proposals are for"`
	VLAN     int      `json:"vlan,omitempty" jsonschema:"instead of a network: a VLAN declared on the sentinel's trunk port, by id"`
	Iface    string   `json:"iface,omitempty"`
	Band     string   `json:"band,omitempty" jsonschema:"2.4, 5 or 6"`
	BSSIDs   []string `json:"bssids,omitempty"`
	Security string   `json:"security,omitempty" jsonschema:"open, owe, wpa2-psk, wpa3-sae or wpa3-transition; required for a network that isn't declared"`
	FT       *bool    `json:"fast_roaming,omitempty"`
	PMF      string   `json:"pmf,omitempty" jsonschema:"required, capable or off"`
	MAC      string   `json:"mac,omitempty" jsonschema:"own or random"`
	Path     string   `json:"path,omitempty" jsonschema:"test (the default) or all"`
}

type proposedJoinLoop struct {
	Network  string             `json:"network"`
	Iface    string             `json:"iface,omitempty"`
	BSSIDs   []string           `json:"bssids,omitempty"`
	Settings []joinSettingInput `json:"settings,omitempty" jsonschema:"one or two ways to join; for a network that isn't declared, each says its security"`
	Joins    int                `json:"joins,omitempty" jsonschema:"1 to 20 a setting"`
	Gap      int                `json:"gap_s,omitempty" jsonschema:"5 to 300 seconds"`
}

type proposeStanceInput struct {
	Site      string            `json:"site" jsonschema:"the site's id"`
	Sentinel  string            `json:"sentinel" jsonschema:"the sentinel's id"`
	Stance    string            `json:"stance" jsonschema:"connect, join_loop, walkabout or segmentation"`
	Connect   *proposedConnect  `json:"connect,omitempty" jsonschema:"a connect's parameters, for stance connect"`
	JoinLoop  *proposedJoinLoop `json:"join_loop,omitempty" jsonschema:"a join loop's parameters, for stance join_loop"`
	Iface     string            `json:"iface,omitempty" jsonschema:"for a walkabout, the Wi-Fi radio to sample (empty: the one carrying the sentinel's link); for segmentation, the trunk to test (empty: the one the declared state has VLANs on)"`
	Minutes   int               `json:"minutes,omitempty" jsonschema:"how long: 5 to 240 for a connect (30 unless given); up to 60 for a join loop (as long as its joins need unless given); 10 to 60 for a walkabout (30 unless given); 5 to 20 for segmentation (as long as its VLANs need unless given)"`
	Reasoning string            `json:"reasoning" jsonschema:"why, for the admins, who read it before deciding: what you saw and what you expect to learn"`
	Effect    string            `json:"effect" jsonschema:"what will happen if it is approved, such as: a-hall joins GUEST for 30 minutes; its Wi-Fi reporting pauses meanwhile"`
}

type proposeStopInput struct {
	Site      string `json:"site" jsonschema:"the site's id"`
	Sentinel  string `json:"sentinel" jsonschema:"the sentinel's id"`
	Reasoning string `json:"reasoning" jsonschema:"why it should end early"`
	Effect    string `json:"effect,omitempty"`
}

type proposalsInput struct {
	Site  string `json:"site" jsonschema:"the site's id"`
	Limit int    `json:"limit,omitempty" jsonschema:"at most this many, newest first: 50 unless given, at most 200"`
}

// ProposalView is a proposal and what came of it.
type ProposalView struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Sentinel   string `json:"sentinel,omitempty"`
	State      string `json:"state" jsonschema:"proposed (waiting for an admin), applied, finished, failed (the sentinel refused), declined, or expired (24 hours undecided, or overtaken)"`
	ProposedBy string `json:"proposed_by"`
	ProposedAt string `json:"proposed_at"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Reasoning  string `json:"reasoning"`
	Effect     string `json:"effect"`
	// NeedsPassword and Undeclared say what the approver supplies.
	NeedsPassword bool   `json:"needs_password,omitempty" jsonschema:"the approver types the network's password, which the site hasn't saved"`
	Undeclared    bool   `json:"undeclared,omitempty" jsonschema:"the network isn't in the site's declared state; approving states the admins are authorised to test it"`
	DecidedBy     string `json:"decided_by,omitempty"`
	DecidedAt     string `json:"decided_at,omitempty"`
	Note          string `json:"note,omitempty" jsonschema:"the deciding admin's note"`
	Changed       bool   `json:"changed,omitempty" jsonschema:"the admin changed it before approving"`
	Result        string `json:"result,omitempty"`
	// Stance is the stance an approval started, or ended.
	Stance   *StanceView      `json:"stance,omitempty"`
	URL      string           `json:"url"`
	Observed ProposalObserved `json:"observed"`
}

// ProposalObserved holds what is proposed, which names a network.
type ProposalObserved struct {
	Params any `json:"params"`
}

func (a app) proposal(now time.Time, p proposalbus.Proposal) ProposalView {
	by := p.By.Label
	if p.By.Kind == auditbus.ActorClaude {
		by = "Claude on behalf of " + p.By.Label
	}
	v := ProposalView{
		ID: p.ID.String(), Kind: p.Kind.String(), State: p.Now(now).String(), ProposedBy: by, ProposedAt: stamp(p.CreatedAt),
		Reasoning: p.Reasoning, Effect: p.Effect, NeedsPassword: p.NeedsPassword, Undeclared: p.Undeclared,
		DecidedBy: p.DecidedBy.Label, DecidedAt: stamp(p.DecidedAt), Note: p.Note, Changed: p.Changed, Result: p.Result,
		URL:      a.base.JoinPath("sites", p.SiteID.String(), "proposals", p.ID.String()).String(),
		Observed: ProposalObserved{Params: decoded(p.Params)},
	}
	if p.SentinelID != (uuid.UUID{}) {
		v.Sentinel = p.SentinelID.String()
	}
	if p.State == proposalbus.StateProposed {
		v.ExpiresAt = stamp(p.ExpiresAt)
	}
	if p.HasStance {
		st := stanceView(p.Stance)
		v.Stance = &st
	}
	return v
}

type proposalOutput struct {
	Proposal ProposalView `json:"proposal"`
	Next     string       `json:"next"`
}

const proposalNext = "Nothing changes until one of the site's admins approves it in belfry's console (the url). Follow it with proposals."

var proposeStance = tool[proposeStanceInput, proposalOutput]{
	name: "propose_stance",
	description: "Proposes switching a sentinel to a stance, for the site's admins to approve or decline in the console: a walkabout, where the approver carries the sentinel about and tags places on their phone (propose_places first if the site has none that fit); a segmentation run, which tries from inside each VLAN the declared state names on a trunk what must and must not be reachable (declare them first with propose_declared_change); a connect or join loop on a network the site's declared state doesn't name, or larger or longer than you may start directly, or over a stance a person started. " +
		"Give your reasoning and the expected effect; the admins read both. A network that isn't declared needs its security said, and its password is typed by the approver, never by you. Only for a site's admins' keys.",
	call: func(ctx context.Context, a app, c caller, in proposeStanceInput) (proposalOutput, error) {
		siteID, sentinelID, err := ids(in.Site, in.Sentinel)
		if err != nil {
			return proposalOutput{}, err
		}
		kind, err := wire.ParseStance(in.Stance)
		if err != nil {
			return proposalOutput{}, invalid("stance is connect, join_loop, walkabout or segmentation")
		}
		sp := proposalbus.StanceParams{Stance: kind, Minutes: in.Minutes}
		switch kind {
		case wire.StanceWalkabout:
			sp.Walkabout = &proposalbus.Walkabout{Iface: in.Iface}
		case wire.StanceSegmentation:
			sp.Segmentation = &proposalbus.Segmentation{Iface: in.Iface}
		}
		if cn := in.Connect; cn != nil {
			sp.Connect = &wire.ConnectParams{
				Via: "wifi", Network: cn.Network, Iface: cn.Iface, Band: cn.Band, BSSIDs: cn.BSSIDs,
				Security: cn.Security, FT: cn.FT, PMF: cn.PMF, MAC: cn.MAC, Path: cn.Path,
			}
			if cn.VLAN != 0 {
				sp.Connect = &wire.ConnectParams{Via: "vlan", Iface: cn.Iface, VLAN: cn.VLAN, Path: cn.Path}
			}
		}
		if jl := in.JoinLoop; jl != nil {
			sp.JoinLoop = &proposalbus.JoinLoop{Network: jl.Network, Iface: jl.Iface, BSSIDs: jl.BSSIDs, Joins: jl.Joins, Gap: jl.Gap}
			for _, s := range jl.Settings {
				sp.JoinLoop.Settings = append(sp.JoinLoop.Settings, wire.JoinSetting{Name: s.Name, Band: s.Band, Security: s.Security, FT: s.FT, PMF: s.PMF, MAC: s.MAC})
			}
		}
		p, err := a.Proposals.ProposeStance(ctx, a.Now(), c.actor, c.access, siteID, sentinelID,
			proposalbus.StanceRequest{Params: sp, Reasoning: in.Reasoning, Effect: in.Effect})
		if err != nil {
			return proposalOutput{}, err
		}
		return proposalOutput{Proposal: a.proposal(a.Now(), p), Next: proposalNext}, nil
	},
}

var proposeStop = tool[proposeStopInput, proposalOutput]{
	name:        "propose_stop",
	description: "Proposes ending the stance a sentinel runs, when a person or an approval started it (one you started, stop_stance ends directly). An admin approves or declines it in the console. Only for a site's admins' keys.",
	call: func(ctx context.Context, a app, c caller, in proposeStopInput) (proposalOutput, error) {
		siteID, sentinelID, err := ids(in.Site, in.Sentinel)
		if err != nil {
			return proposalOutput{}, err
		}
		p, err := a.Proposals.ProposeStop(ctx, a.Now(), c.actor, c.access, siteID, sentinelID, in.Reasoning, in.Effect)
		if err != nil {
			return proposalOutput{}, err
		}
		return proposalOutput{Proposal: a.proposal(a.Now(), p), Next: proposalNext}, nil
	},
}

type proposalsOutput struct {
	Proposals []ProposalView `json:"proposals"`
}

var proposalsTool = tool[proposalsInput, proposalsOutput]{
	name:        "proposals",
	description: "A site's proposals, newest first: what each asks, why, where it is up to (waiting, applied, finished, failed, declined or expired), who decided it and their note.",
	call: func(ctx context.Context, a app, c caller, in proposalsInput) (proposalsOutput, error) {
		siteID, err := parseID("site", in.Site)
		if err != nil {
			return proposalsOutput{}, err
		}
		list, err := a.Proposals.Proposals(ctx, c.access, siteID, in.Limit)
		if err != nil {
			return proposalsOutput{}, err
		}
		now := a.Now()
		out := proposalsOutput{Proposals: make([]ProposalView, 0, len(list))}
		for _, p := range list {
			out.Proposals = append(out.Proposals, a.proposal(now, p))
		}
		return out, nil
	},
}
