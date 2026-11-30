package apiapp

import (
	"context"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/wire"
)

// The tools that act (docs/08, "Investigating directly"): Claude moves a
// sentinel's connection and asks it to check or scan now, and sees the
// result in the same answer. The rules on what it may do are
// sentinelbus's; these read the input, call the bus once, and wait for
// the sentinel as the bus says.

// How long a tool waits for the sentinel. Under a minute, because a proxy
// on the way may end a request held longer (docs/05, "Commands"), as the
// sentinel's long poll does.
const (
	connectWait = 50 * time.Second
	nowWait     = 30 * time.Second
	stopWait    = 15 * time.Second
)

type connectInput struct {
	Site     string   `json:"site" jsonschema:"the site's id"`
	Sentinel string   `json:"sentinel" jsonschema:"the sentinel's id"`
	Network  string   `json:"network,omitempty" jsonschema:"a network name from the site's declared state (declared_state); no other is joined. Not for a VLAN"`
	VLAN     int      `json:"vlan,omitempty" jsonschema:"instead of a network: a VLAN the declared state names on the sentinel's trunk port, by id; the sentinel connects to it wired, on a subinterface, and the Wi-Fi fields don't apply"`
	Iface    string   `json:"iface,omitempty" jsonschema:"the Wi-Fi interface to use, from get_sentinel's capabilities; empty picks one that doesn't carry the sentinel's own connection. For a VLAN, the trunk, empty for the one it is declared on"`
	Band     string   `json:"band,omitempty" jsonschema:"2.4, 5 or 6 to join on that band only"`
	BSSIDs   []string `json:"bssids,omitempty" jsonschema:"join only these access points, such as 00:00:5e:00:53:01"`
	Security string   `json:"security,omitempty" jsonschema:"open, owe, wpa2-psk, wpa3-sae or wpa3-transition; empty joins as the network offers"`
	FT       *bool    `json:"fast_roaming,omitempty" jsonschema:"true to join only with fast roaming (802.11r), false only without; empty as the network offers"`
	PMF      string   `json:"pmf,omitempty" jsonschema:"required, capable or off; capable unless given"`
	MAC      string   `json:"mac,omitempty" jsonschema:"own (the default) or random"`
	Path     string   `json:"path,omitempty" jsonschema:"test (the default): only the probes use the new connection, and the sentinel keeps reaching belfry as it does; all: everything goes over it, belfry included, the whole client's view. With all, a sentinel that can't reach belfry over it within 2 minutes goes back by itself, as unreachable. Use all only when asked, or when the sentinel has no other connection"`
	Minutes  int      `json:"minutes,omitempty" jsonschema:"how long before the sentinel goes back to passive by itself: 5 to 240, 30 unless given"`
	Reason   string   `json:"reason" jsonschema:"why, in a sentence; the site's admins read it in the audit"`
}

type stopInput struct {
	Site     string `json:"site" jsonschema:"the site's id"`
	Sentinel string `json:"sentinel" jsonschema:"the sentinel's id"`
	Reason   string `json:"reason,omitempty" jsonschema:"why, in a sentence"`
}

// StanceView is an active stance: what, until when, who started it.
type StanceView struct {
	ID        string `json:"id"`
	Stance    string `json:"stance"`
	Until     string `json:"until"`
	StartedBy string `json:"started_by" jsonschema:"a person, or Claude on behalf of a person"`
	StartedAt string `json:"started_at"`
	Reason    string `json:"reason,omitempty"`
	// Accepted is when the sentinel said it started; absent until then.
	Accepted string `json:"accepted,omitempty"`
	Ended    string `json:"ended,omitempty"`
	// EndReason is how it ended: finished, stopped, replaced, timer,
	// offline, unreachable, restarted, or refused: with the sentinel's
	// reason.
	EndReason string         `json:"end_reason,omitempty"`
	Observed  StanceObserved `json:"observed"`
}

// StanceObserved holds the stance's parameters, which name a network as
// it was heard on the air.
type StanceObserved struct {
	Params any `json:"params,omitempty"`
}

func stanceView(st sentinelbus.Stance) StanceView {
	by := st.By.Label
	if st.By.Kind == auditbus.ActorClaude {
		by = "Claude on behalf of " + st.By.Label
	}
	return StanceView{
		ID: st.ID.String(), Stance: st.Kind.String(), Until: stamp(st.Until), StartedBy: by, StartedAt: stamp(st.CreatedAt),
		Reason: st.Reason, Accepted: stamp(st.AcceptedAt), Ended: stamp(st.EndedAt), EndReason: st.EndReason,
		Observed: StanceObserved{Params: decoded(st.Params)},
	}
}

type connectOutput struct {
	Stance StanceView `json:"stance"`
	State  string     `json:"state" jsonschema:"asked: the sentinel hasn't taken it up yet; joining: no join has reached its first traffic yet (see the join events); joined: it has, and the first probes are on their way; connected: the first round of probes is in; refused or ended: the stance is over (see end_reason)"`
	// Next says how to follow a stance still on its way.
	Next     string           `json:"next,omitempty"`
	Observed ProgressObserved `json:"observed"`
}

// ProgressObserved is what the sentinel reported, oldest first.
type ProgressObserved struct {
	Events  []Event  `json:"events" jsonschema:"join phases, failures and disconnections, the stance's own events, and check.ran when a round of probes is in"`
	Metrics []Metric `json:"metrics" jsonschema:"what the probes over the new connection measured"`
}

var connectSentinel = tool[connectInput, connectOutput]{
	name: "connect_sentinel",
	description: "Connects a sentinel to one of its site's declared Wi-Fi networks, or a VLAN declared on its trunk port (vlan), for a while, as a connect stance, replacing the stance it runs if Claude started that one. " +
		"Only the site's admins' keys may, while the site allows it; the password is the one the site saved, never given here. " +
		"Waits up to 50 seconds for the join's phases and the first round of probes over the new connection, and returns what arrived. " +
		"The sentinel goes back to passive by itself after minutes; stop_stance ends it sooner. Requires a reason.",
	call: func(ctx context.Context, a app, c caller, in connectInput) (connectOutput, error) {
		siteID, sentinelID, err := ids(in.Site, in.Sentinel)
		if err != nil {
			return connectOutput{}, err
		}
		if in.Minutes < 0 {
			return connectOutput{}, invalid("minutes is 5 to 240")
		}
		st, err := a.Sentinels.Connect(ctx, a.Now(), c.actor, c.access, siteID, sentinelID, sentinelbus.ConnectRequest{
			Params: connectParamsOf(in),
			For:    time.Duration(in.Minutes) * time.Minute, Reason: in.Reason,
		})
		if err != nil {
			return connectOutput{}, err
		}

		p, err := a.Sentinels.AwaitConnect(ctx, a.Now(), c.access, siteID, st, connectWait)
		if err != nil {
			return connectOutput{}, err
		}
		out := connectOutput{Stance: stanceView(p.Stance), State: connectState(p), Observed: ProgressObserved{Events: []Event{}, Metrics: []Metric{}}}
		for _, e := range p.Events {
			out.Observed.Events = append(out.Observed.Events, event(e))
		}
		for _, m := range p.Metrics {
			out.Observed.Metrics = append(out.Observed.Metrics, metric(m))
		}
		if !p.Done() {
			out.Next = "The stance is still on its way: get_sentinel shows it, and events with type join. since " + stamp(st.CreatedAt) + " show its joins."
		}
		return out, nil
	},
}

func connectState(p sentinelbus.ConnectProgress) string {
	switch {
	case strings.HasPrefix(p.Stance.EndReason, "refused"):
		return "refused"
	case !p.Stance.Live():
		return "ended"
	case p.Probed:
		return "connected"
	case p.Joined:
		return "joined"
	case p.Stance.AcceptedAt.IsZero():
		return "asked"
	}
	return "joining"
}

type nowOutput struct {
	Asked    string      `json:"asked" jsonschema:"when belfry asked; what is returned arrived since"`
	State    string      `json:"state" jsonschema:"done: every round is in; refused: the sentinel wouldn't (see reason); waiting: it answered, and some results may still come; unanswered: it hasn't answered, and may be offline"`
	Reason   string      `json:"reason,omitempty"`
	Observed NowObserved `json:"observed"`
}

// NowObserved is what arrived from the sentinel since belfry asked,
// oldest first.
type NowObserved struct {
	Events  []Event  `json:"events"`
	Metrics []Metric `json:"metrics,omitzero"`
	Scans   []Scan   `json:"scans,omitzero"`
}

func runNow(kind wire.CommandKind) func(context.Context, app, caller, sentinelInput) (nowOutput, error) {
	return func(ctx context.Context, a app, c caller, in sentinelInput) (nowOutput, error) {
		siteID, sentinelID, err := ids(in.Site, in.Sentinel)
		if err != nil {
			return nowOutput{}, err
		}
		r, err := a.Sentinels.RunNow(ctx, a.Now(), c.actor, c.access, siteID, sentinelID, kind, nowWait)
		if err != nil {
			return nowOutput{}, err
		}

		out := nowOutput{Asked: stamp(r.Asked), Reason: r.Refused, Observed: NowObserved{Events: []Event{}}}
		switch {
		case r.Refused != "":
			out.State = "refused"
		case r.Done:
			out.State = "done"
		case r.Answered:
			out.State = "waiting"
		default:
			out.State = "unanswered"
		}
		for _, e := range r.Events {
			out.Observed.Events = append(out.Observed.Events, event(e))
		}
		for _, m := range r.Metrics {
			out.Observed.Metrics = append(out.Observed.Metrics, metric(m))
		}
		for _, s := range r.Scans {
			out.Observed.Scans = append(out.Observed.Scans, Scan{At: stamp(s.At), Iface: s.Iface, Observed: ScanObserved{APs: decoded(s.APs)}})
		}
		return out, nil
	}
}

var checkNow = tool[sentinelInput, nowOutput]{
	name: "check_now",
	description: "Runs a round of a sentinel's probes at once (the gateway, DNS, encrypted DNS and HTTP targets) on its own connection, and over a connect stance's while one runs, and returns what they measured. " +
		"Waits up to 30 seconds. Only the site's admins' keys may, while the site allows it.",
	call: runNow(wire.CommandCheckNow),
}

var scanNow = tool[sentinelInput, nowOutput]{
	name: "scan_now",
	description: "Has a sentinel scan every radio at once and returns what it heard: each access point's network name, BSSID, channel, signal and security. " +
		"Waits up to 30 seconds. Only the site's admins' keys may, while the site allows it.",
	call: runNow(wire.CommandScanNow),
}

type stopOutput struct {
	Stance StanceView `json:"stance"`
	State  string     `json:"state" jsonschema:"stopped: the sentinel is passive again; stopping: it has been asked, and ends the stance within seconds of hearing"`
}

var stopStance = tool[stopInput, stopOutput]{
	name: "stop_stance",
	description: "Returns a sentinel to passive now, ending the stance it runs, if Claude started that stance. A stance a person started answers busy, with who and until when. " +
		"Waits up to 15 seconds for the sentinel to say it stopped.",
	call: func(ctx context.Context, a app, c caller, in stopInput) (stopOutput, error) {
		siteID, sentinelID, err := ids(in.Site, in.Sentinel)
		if err != nil {
			return stopOutput{}, err
		}
		st, live, err := a.Sentinels.LiveStance(ctx, c.access, siteID, sentinelID)
		switch {
		case err != nil:
			return stopOutput{}, err
		case !live:
			return stopOutput{}, invalid("the sentinel is passive; there is no stance to stop")
		}
		if err := a.Sentinels.StopStance(ctx, a.Now(), c.actor, c.access, siteID, sentinelID, in.Reason); err != nil {
			return stopOutput{}, err
		}

		p, err := a.Sentinels.AwaitEnd(ctx, c.access, siteID, st, stopWait)
		if err != nil {
			return stopOutput{}, err
		}
		out := stopOutput{Stance: stanceView(p), State: "stopping"}
		if !p.Live() {
			out.State = "stopped"
		}
		return out, nil
	},
}

// connectParamsOf is the tool's input as a connect's parameters: via vlan
// when it names a VLAN.
func connectParamsOf(in connectInput) wire.ConnectParams {
	if in.VLAN != 0 {
		return wire.ConnectParams{Via: "vlan", Iface: in.Iface, VLAN: in.VLAN, Path: in.Path}
	}
	return wire.ConnectParams{
		Network: in.Network, Iface: in.Iface, Band: in.Band, BSSIDs: in.BSSIDs,
		Security: in.Security, FT: in.FT, PMF: in.PMF, MAC: in.MAC, Path: in.Path,
	}
}
