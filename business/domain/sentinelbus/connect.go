package sentinelbus

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Connecting a sentinel to one of its site's networks, and checking and
// scanning now: what an admin does from the console and Claude does
// directly while it investigates (docs/08, "Investigating directly").
//
// The rules are here, not in the tools, so the console and MCP can't
// drift apart: only the site's declared networks, with the password the
// site saved; a connect lasts 5 minutes to 4 hours. Claude meets more:
// the site's setting must allow it, it never replaces or stops a stance a
// person started (busy), and it switches a sentinel at most 20 times an
// hour.

// The errors a direct action meets, besides sitebus.ErrForbidden for a
// viewer, or for Claude where the site's setting is off.
var (
	// ErrBusy is a stance a person started, which Claude may neither
	// replace nor stop. It comes as a *BusyError, which says whose it is
	// and when it ends.
	ErrBusy = errors.New("busy")

	// ErrRateLimited is Claude switching one sentinel more often than an
	// hour allows.
	ErrRateLimited = errors.New("rate limited")
)

// BusyError is ErrBusy, with the stance in the way.
type BusyError struct {
	By     string
	Stance wire.Stance
	Until  time.Time
}

func (e *BusyError) Error() string {
	return fmt.Sprintf("busy: %s started a %s stance on this sentinel, which runs until %s UTC; only a person can end it early, so ask them, or wait for it to end",
		e.By, e.Stance.String(), e.Until.UTC().Format("2006-01-02 15:04"))
}

func (e *BusyError) Is(target error) bool { return target == ErrBusy }

// Bounds on connecting (docs/04, "Connect"; docs/08).
const (
	connectDefault = 30 * time.Minute
	connectMin     = 5 * time.Minute

	// claudeSwitches is how many stances Claude may start on one sentinel
	// in claudeWindow.
	claudeSwitches = 20
	claudeWindow   = time.Hour
)

// DeclaredNetwork is what the site's declared state says of a network.
type DeclaredNetwork struct {
	SSID     string
	Security string
	PMF      string
	FT       bool
	Bands    []string
}

// ConnectSources are where Connect reads what other buses keep: the
// site's declared networks, its saved passwords, sealed to a sentinel's
// key, and whether Claude may act directly. belfry hands them in, so the
// buses don't import each other.
type ConnectSources struct {
	Network         func(ctx context.Context, siteID uuid.UUID, ssid string) (DeclaredNetwork, bool, error)
	Seal            func(ctx context.Context, siteID uuid.UUID, ssid string, sealKey []byte) ([]byte, bool, error)
	ClaudeMaySwitch func(ctx context.Context, siteID uuid.UUID) (bool, error)

	// VLANs is the VLANs the current declared state names on a sentinel's
	// trunk ports, by trunk interface, for segmentation.
	VLANs func(ctx context.Context, siteID, sentinelID uuid.UUID) (map[string][]wire.SegVLAN, error)
}

// UseConnect sets where Connect reads from; once, while wiring.
func (b *Business) UseConnect(c ConnectSources) { b.connect = c }

// ConnectRequest is a connect stance to start.
type ConnectRequest struct {
	Params wire.ConnectParams
	// For is how long: 30 minutes when zero, 5 minutes to 4 hours.
	For    time.Duration
	Reason string

	// Approved is set when a person starts it by approving a proposal.
	Approved *Approved
}

// Approved is what approving a proposal adds to a stance a person starts
// from it (docs/08, "A proposal's life").
type Approved struct {
	// Undeclared lets the stance join a network the site's declared state
	// doesn't name: the approver has stated that the site's admins are
	// authorised to test it (docs/01, "The policy").
	Undeclared bool

	// Password is the network's, typed by the approver, for a network
	// whose password the site hasn't saved. It is sealed to the sentinel
	// and kept nowhere.
	Password string

	// Then records the approval in the stance's own transaction.
	Then func(ctx context.Context, tx pgdb.DB, st Stance) error
}

// then is the hook that runs an approval's Then, if any.
func (ap *Approved) then() func(ctx context.Context, tx pgdb.DB, store Storer, st Stance) error {
	if ap == nil || ap.Then == nil {
		return nil
	}
	return func(ctx context.Context, tx pgdb.DB, _ Storer, st Stance) error { return ap.Then(ctx, tx, st) }
}

// Connect starts a connect stance on a sentinel, replacing the one it
// runs, as actor: a person, or Claude on a person's behalf. See the rules
// above.
func (b *Business) Connect(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, req ConnectRequest) (Stance, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return Stance{}, err
	}
	if err := b.claudeMay(ctx, actor, siteID); err != nil {
		return Stance{}, err
	}

	req.For = cmp.Or(req.For, connectDefault)
	switch {
	case req.For < connectMin || req.For > maxStance:
		return Stance{}, fmt.Errorf("%w: a connect lasts from 5 minutes to 4 hours", ErrInvalid)
	case actor.Kind == auditbus.ActorClaude && strings.TrimSpace(req.Reason) == "":
		return Stance{}, fmt.Errorf("%w: say why, in reason; the site's admins read it in the audit", ErrInvalid)
	}

	p, open, err := b.connectParams(ctx, s, req.Params, req.Approved)
	if err != nil {
		return Stance{}, err
	}

	sealed, err := b.sealFor(ctx, s, p.Network, !open, req.Approved)
	if err != nil {
		return Stance{}, err
	}

	params, err := json.Marshal(p)
	if err != nil {
		return Stance{}, err
	}
	return b.startStance(ctx, now, actor, s, siteID,
		NewStance{Kind: wire.StanceConnect, Params: params, For: req.For, Sealed: sealed, Reason: req.Reason},
		b.claudeGuard(actor), req.Approved.then())
}

// connectParams checks p against the site's declared state and what the
// sentinel said its interfaces can do, and fills in the defaults. open is
// whether the network takes no password.
func (b *Business) connectParams(ctx context.Context, s Sentinel, p wire.ConnectParams, approved *Approved) (wire.ConnectParams, bool, error) {
	p.Via, p.Path = cmp.Or(p.Via, "wifi"), cmp.Or(p.Path, "test")
	p.Network = strings.TrimSpace(p.Network)
	if p.Via == "vlan" {
		return b.vlanParams(ctx, s, p)
	}

	switch {
	case p.Via != "wifi":
		return p, false, fmt.Errorf("%w: a connect is via wifi, or vlan for a VLAN on a trunk port", ErrInvalid)
	case p.Path != "test" && p.Path != "all":
		return p, false, fmt.Errorf("%w: path is test, where only the checks use the new connection, or all, where everything does, belfry included", ErrInvalid)
	case p.Network == "":
		return p, false, fmt.Errorf("%w: name the network, one of the site's declared networks", ErrInvalid)
	case !oneOf(p.Band, "", "2.4", "5", "6"):
		return p, false, fmt.Errorf("%w: a band is 2.4, 5 or 6", ErrInvalid)
	case !oneOf(p.Security, "", "open", "owe", "wpa2-psk", "wpa3-sae", "wpa3-transition"):
		return p, false, fmt.Errorf("%w: security is open, owe, wpa2-psk, wpa3-sae or wpa3-transition, or empty to join as the network offers", ErrInvalid)
	case !oneOf(p.PMF, "", "required", "capable", "off"):
		return p, false, fmt.Errorf("%w: pmf is required, capable or off", ErrInvalid)
	case !oneOf(p.MAC, "", "own", "random"):
		return p, false, fmt.Errorf("%w: mac is own or random", ErrInvalid)
	case len(p.BSSIDs) > 8:
		return p, false, fmt.Errorf("%w: name at most 8 access points", ErrInvalid)
	}
	for i, bssid := range p.BSSIDs {
		hw, err := net.ParseMAC(strings.TrimSpace(bssid))
		if err != nil || len(hw) != 6 {
			return p, false, fmt.Errorf("%w: %q is not a BSSID, like 00:00:5e:00:53:01", ErrInvalid, clip(bssid, 40))
		}
		p.BSSIDs[i] = hw.String()
	}

	if len(s.Capabilities) > 0 {
		radio := func(c wire.Capability) bool { return c.Wireless && (p.Iface == "" || c.Iface == p.Iface) }
		if !slices.ContainsFunc(s.Capabilities, radio) {
			if p.Iface != "" {
				return p, false, fmt.Errorf("%w: %s has no Wi-Fi interface called %q", ErrInvalid, s.Name, clip(p.Iface, 32))
			}
			return p, false, fmt.Errorf("%w: %s has no Wi-Fi interface", ErrInvalid, s.Name)
		}
	}

	n, declared, err := b.connect.Network(ctx, s.SiteID, p.Network)
	switch {
	case err != nil:
		return p, false, err
	case !declared && (approved == nil || !approved.Undeclared):
		return p, false, fmt.Errorf("%w: %q is not one of the networks in the site's declared state; a sentinel joins only those, and joining any other is a person's decision", ErrInvalid, clip(p.Network, 32))
	case !declared && p.Security == "":
		return p, false, fmt.Errorf("%w: %q isn't declared, so its security must be said", ErrInvalid, clip(p.Network, 32))
	case strings.Contains(n.Security, "enterprise"):
		return p, false, fmt.Errorf("%w: %q is an enterprise network, which a sentinel can't join yet", ErrInvalid, p.Network)
	case p.Band != "" && len(n.Bands) > 0 && !slices.Contains(n.Bands, p.Band):
		return p, false, fmt.Errorf("%w: %q is declared on %s GHz only", ErrInvalid, p.Network, strings.Join(n.Bands, " and "))
	}

	security := cmp.Or(p.Security, n.Security)
	return p, security == "open" || security == "owe", nil
}

// vlanParams checks a connect to a VLAN on a trunk port: one the current
// declared state names on that sentinel's trunk, and only those, since a
// VLAN is a network the site's admins declared. No password is needed.
func (b *Business) vlanParams(ctx context.Context, s Sentinel, p wire.ConnectParams) (wire.ConnectParams, bool, error) {
	p.Network, p.Band, p.Security, p.PMF, p.MAC, p.FT, p.BSSIDs = "", "", "", "", "", nil, nil
	switch {
	case p.Path != "test" && p.Path != "all":
		return p, false, fmt.Errorf("%w: path is test, where only the checks use the new connection, or all, where everything does, belfry included", ErrInvalid)
	case p.VLAN < 1 || p.VLAN > 4094:
		return p, false, fmt.Errorf("%w: name the VLAN, by its id, 1 to 4094", ErrInvalid)
	case b.connect.VLANs == nil:
		return p, false, fmt.Errorf("%w: this belfry can't read declared VLANs", ErrInvalid)
	}
	trunks, err := b.connect.VLANs(ctx, s.SiteID, s.ID)
	if err != nil {
		return p, false, err
	}
	var on []string
	for iface, vlans := range trunks {
		if (p.Iface == "" || p.Iface == iface) && slices.ContainsFunc(vlans, func(v wire.SegVLAN) bool { return v.ID == p.VLAN }) {
			on = append(on, iface)
		}
	}
	slices.Sort(on)
	switch {
	case len(on) == 0:
		return p, false, fmt.Errorf("%w: VLAN %d isn't declared on %s's trunk ports; a sentinel connects only to declared VLANs", ErrInvalid, p.VLAN, s.Name)
	case len(on) > 1:
		return p, false, fmt.Errorf("%w: VLAN %d is declared on %s; name the trunk", ErrInvalid, p.VLAN, strings.Join(on, " and "))
	}
	p.Iface = on[0]
	if len(s.Capabilities) > 0 && !slices.ContainsFunc(s.Capabilities, func(c wire.Capability) bool { return c.Iface == p.Iface && c.VLAN }) {
		return p, false, fmt.Errorf("%w: %s reports that %s can't carry VLANs", ErrInvalid, s.Name, p.Iface)
	}
	return p, true, nil
}

// later is the later of two times: a tool's clock in a test may run ahead
// of the wall clock or behind it, and a period must cover both.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func oneOf(v string, allowed ...string) bool { return slices.Contains(allowed, v) }

// claudeMay refuses Claude where the site's admins have turned off its
// direct actions; a person passes.
func (b *Business) claudeMay(ctx context.Context, actor auditbus.Actor, siteID uuid.UUID) error {
	if actor.Kind != auditbus.ActorClaude {
		return nil
	}
	on, err := b.connect.ClaudeMaySwitch(ctx, siteID)
	switch {
	case err != nil:
		return err
	case !on:
		return fmt.Errorf("%w: this site's admins have turned off Claude changing how its sentinels connect (the site's settings); propose the change instead", sitebus.ErrForbidden)
	}
	return nil
}

// stanceGuard decides, inside a stance's transaction and with the
// sentinel locked, whether actor may replace or stop cur (nil when the
// sentinel is passive).
type stanceGuard func(ctx context.Context, store Storer, now time.Time, s Sentinel, cur *Stance) error

// claudeGuard is Claude's limits on starting a stance (docs/08): not over
// a person's, and at most claudeSwitches an hour. A person has none.
func (b *Business) claudeGuard(actor auditbus.Actor) stanceGuard {
	if actor.Kind != auditbus.ActorClaude {
		return nil
	}
	return func(ctx context.Context, store Storer, now time.Time, s Sentinel, cur *Stance) error {
		if cur != nil && cur.By.Kind != auditbus.ActorClaude {
			return busy(*cur)
		}
		n, err := store.CountStancesBy(ctx, s.ID, auditbus.ActorClaude, wire.Stance{}, now.Add(-claudeWindow))
		switch {
		case err != nil:
			return err
		case n >= claudeSwitches:
			return fmt.Errorf("%w: Claude has switched %s %d times in the last hour, the most it may, so a looping conversation can't flap the site's access points; wait, or ask a person", ErrRateLimited, s.Name, n)
		}
		return nil
	}
}

// stopGuard is Claude's limit on stopping: only a stance Claude started.
func stopGuard(actor auditbus.Actor) stanceGuard {
	if actor.Kind != auditbus.ActorClaude {
		return nil
	}
	return func(_ context.Context, _ Storer, _ time.Time, _ Sentinel, cur *Stance) error {
		if cur != nil && cur.By.Kind != auditbus.ActorClaude {
			return busy(*cur)
		}
		return nil
	}
}

func busy(st Stance) *BusyError {
	return &BusyError{By: st.By.Label, Stance: st.Kind, Until: st.Until}
}

// ConnectProgress is how a connect is going: the stance as it is now, and
// what the sentinel reported of it, oldest first.
type ConnectProgress struct {
	Stance Stance

	// Joined is whether a join got as far as its first traffic, and
	// Probed whether the first round of probes over it is in.
	Joined, Probed bool

	// Events are its join, stance and check events; Metrics what its
	// probes measured.
	Events  []Event
	Metrics []Metric
}

// Done reports whether there is nothing more to wait for: the stance
// ended, or its first probes are in.
func (p ConnectProgress) Done() bool { return !p.Stance.Live() || p.Probed }

// AwaitConnect waits up to wait for a connect stance's first probes, or
// its end, and returns how far it got, for a person who may see the site.
func (b *Business) AwaitConnect(ctx context.Context, now time.Time, a sitebus.Access, siteID uuid.UUID, st Stance, wait time.Duration) (ConnectProgress, error) {
	if !a.CanView(siteID) || st.SiteID != siteID {
		return ConnectProgress{}, sitebus.ErrNotFound
	}
	var p ConnectProgress
	err := b.await(ctx, st.SentinelID, wait, func() (bool, error) {
		var err error
		p, err = b.connectProgress(ctx, now, st)
		return p.Done(), err
	})
	return p, err
}

// AwaitEnd waits up to wait for st to end, and returns it as it is then,
// for a person who may see the site.
func (b *Business) AwaitEnd(ctx context.Context, a sitebus.Access, siteID uuid.UUID, st Stance, wait time.Duration) (Stance, error) {
	if !a.CanView(siteID) || st.SiteID != siteID {
		return Stance{}, sitebus.ErrNotFound
	}
	cur := st
	err := b.await(ctx, st.SentinelID, wait, func() (bool, error) {
		var err error
		cur, err = b.storer.StanceByID(ctx, st.ID)
		return !cur.Live(), err
	})
	return cur, err
}

func (b *Business) connectProgress(ctx context.Context, now time.Time, st Stance) (ConnectProgress, error) {
	cur, err := b.storer.StanceByID(ctx, st.ID)
	if err != nil {
		return ConnectProgress{}, fmt.Errorf("reading a stance: %w", err)
	}
	p := ConnectProgress{Stance: cur}

	since, until := st.CreatedAt.Add(-time.Second), later(now, time.Now()).Add(time.Minute)
	events, err := b.storer.EventHistory(ctx, st.SiteID, History{SentinelID: st.SentinelID, Since: since, Until: until, Limit: maxProgress})
	if err != nil {
		return ConnectProgress{}, fmt.Errorf("reading a stance's events: %w", err)
	}
	for _, e := range slices.Backward(events) {
		switch {
		case strings.HasPrefix(e.Type, "join."):
			if e.Type == "join.phase" && bodyField(e, "phase") == "first_traffic" {
				p.Joined = true
			}
		case strings.HasPrefix(e.Type, "stance."):
			if bodyField(e, "id") != st.ID.String() {
				continue
			}
		case e.Type == "check.ran":
			if bodyField(e, "why") != "first" {
				continue
			}
			p.Probed = true
		default:
			continue
		}
		p.Events = append(p.Events, e)
	}

	metrics, err := b.storer.Observations(ctx, st.SiteID, History{SentinelID: st.SentinelID, Since: since, Until: until, Limit: maxProgress})
	if err != nil {
		return ConnectProgress{}, fmt.Errorf("reading a stance's probes: %w", err)
	}
	for _, m := range slices.Backward(metrics) {
		if m.Stance == wire.StanceConnect.String() {
			p.Metrics = append(p.Metrics, m)
		}
	}
	return p, nil
}

// maxProgress bounds what a progress or a check reads: a connect's first
// minute, or one round of probes, is far less.
const maxProgress = 200

func bodyField(e Event, field string) string {
	var body map[string]any
	if json.Unmarshal(e.Body, &body) != nil {
		return ""
	}
	v, _ := body[field].(string)
	return v
}

// await calls done each time the sentinel is heard from, and once at the
// start, until it reports true, wait has passed or ctx ends. Running out
// of time is not an error: done's last answer says how far it got.
func (b *Business) await(ctx context.Context, sentinelID uuid.UUID, wait time.Duration, done func() (bool, error)) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		heard := b.heard.next(sentinelID)
		ok, err := done()
		if err != nil || ok {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-heard:
		}
	}
}

// Checks and scans asked for now (check.now, scan.now). They live in
// memory, not in the database: each is asked for by a caller that waits
// for its answer and forgets it when done waiting, so one belfry restart
// loses only answers nobody is waiting for any more.

// maxAsked is how many checks and scans may wait for one sentinel.
const maxAsked = 4

type askedNow struct {
	mu   sync.Mutex
	byID map[uuid.UUID][]*ask // by sentinel
}

type ask struct {
	cmd    wire.Command
	answer *wire.Ack
}

func (n *askedNow) add(sentinelID uuid.UUID, kind wire.CommandKind) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.byID[sentinelID]) >= maxAsked {
		return "", false
	}
	if n.byID == nil {
		n.byID = make(map[uuid.UUID][]*ask)
	}
	id := "now-" + uuid.NewV7().String()
	n.byID[sentinelID] = append(n.byID[sentinelID], &ask{cmd: wire.Command{ID: id, Kind: kind}})
	return id, true
}

// commands is what waits unanswered for the sentinel.
func (n *askedNow) commands(sentinelID uuid.UUID) []wire.Command {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []wire.Command
	for _, a := range n.byID[sentinelID] {
		if a.answer == nil {
			out = append(out, a.cmd)
		}
	}
	return out
}

// answer keeps ack if it answers one asked of the sentinel.
func (n *askedNow) answer(sentinelID uuid.UUID, ack wire.Ack) bool {
	if !strings.HasPrefix(ack.ID, "now-") {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range n.byID[sentinelID] {
		if a.cmd.ID == ack.ID && a.answer == nil {
			a.answer = &ack
		}
	}
	return true
}

func (n *askedNow) answered(sentinelID uuid.UUID, id string) (wire.Ack, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range n.byID[sentinelID] {
		if a.cmd.ID == id && a.answer != nil {
			return *a.answer, true
		}
	}
	return wire.Ack{}, false
}

func (n *askedNow) forget(sentinelID uuid.UUID, id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.byID[sentinelID] = slices.DeleteFunc(n.byID[sentinelID], func(a *ask) bool { return a.cmd.ID == id })
	if len(n.byID[sentinelID]) == 0 {
		delete(n.byID, sentinelID)
	}
}

// NowResult is what a check or scan asked for now found.
type NowResult struct {
	// Asked is when belfry asked; the results are what arrived since.
	Asked time.Time

	// Answered is whether the sentinel answered the command, and Refused
	// why it wouldn't, when it wouldn't. Done is whether every round is
	// in (each ends with a check.ran or scan.ran event).
	Answered bool
	Refused  string
	Done     bool

	Events  []Event
	Metrics []Metric
	Scans   []Scan
}

// RunNow asks a sentinel to check (wire.CommandCheckNow) or scan
// (wire.CommandScanNow) now, as actor, and waits up to wait for what it
// finds. Only the site's admins may; Claude only while the site's setting
// allows. A check runs on the passive link and, while a connect stance
// has joined, over it too, so it waits for both rounds.
func (b *Business) RunNow(ctx context.Context, now time.Time, actor auditbus.Actor, a sitebus.Access, siteID, sentinelID uuid.UUID, kind wire.CommandKind, wait time.Duration) (NowResult, error) {
	s, err := b.adminSentinel(ctx, a, siteID, sentinelID)
	if err != nil {
		return NowResult{}, err
	}
	if err := b.claudeMay(ctx, actor, siteID); err != nil {
		return NowResult{}, err
	}
	if !kind.Equal(wire.CommandCheckNow) && !kind.Equal(wire.CommandScanNow) {
		return NowResult{}, fmt.Errorf("%w: only checks and scans run now", ErrInvalid)
	}

	rounds := 1
	if kind.Equal(wire.CommandCheckNow) {
		if st, err := b.storer.LiveStance(ctx, s.ID); err == nil && st.Kind == wire.StanceConnect && !st.AcceptedAt.IsZero() {
			rounds = 2
		}
	}

	id, ok := b.asked.add(s.ID, kind)
	if !ok {
		return NowResult{}, fmt.Errorf("%w: %d checks and scans already wait for %s; wait for them", ErrRateLimited, maxAsked, s.Name)
	}
	defer b.asked.forget(s.ID, id)
	b.WakeSite(siteID)

	ran := "check.ran"
	if kind.Equal(wire.CommandScanNow) {
		ran = "scan.ran"
	}
	res := NowResult{Asked: now}
	err = b.await(ctx, s.ID, wait, func() (bool, error) {
		var err error
		res, err = b.nowResult(ctx, now, s, id, ran, rounds)
		return res.Refused != "" || res.Done, err
	})
	return res, err
}

func (b *Business) nowResult(ctx context.Context, asked time.Time, s Sentinel, id, ran string, rounds int) (NowResult, error) {
	res := NowResult{Asked: asked}
	if ack, ok := b.asked.answered(s.ID, id); ok {
		res.Answered = true
		if ack.Outcome == wire.OutcomeRefused {
			res.Refused = cmp.Or(clip(ack.Reason, 200), "refused, without saying why")
			return res, nil
		}
	}

	// The sentinel stamps with belfry's clock; a little slack covers what
	// is left of the difference.
	since, until := asked.Add(-2*time.Second), later(asked, time.Now()).Add(time.Minute)
	q := History{SentinelID: s.ID, Since: since, Until: until, Limit: maxProgress}

	events, err := b.storer.EventHistory(ctx, s.SiteID, q)
	if err != nil {
		return NowResult{}, fmt.Errorf("reading what a check found: %w", err)
	}
	n := 0
	for _, e := range slices.Backward(events) {
		if e.Type == ran && (ran != "check.ran" || bodyField(e, "why") == "asked") {
			n++
		}
		res.Events = append(res.Events, e)
	}
	res.Done = n >= rounds

	if ran == "scan.ran" {
		res.Scans, err = b.storer.ScansSince(ctx, s.ID, since)
		return res, err
	}
	metrics, err := b.storer.Observations(ctx, s.SiteID, q)
	if err != nil {
		return NowResult{}, fmt.Errorf("reading what a check found: %w", err)
	}
	for _, m := range slices.Backward(metrics) {
		res.Metrics = append(res.Metrics, m)
	}
	return res, nil
}
