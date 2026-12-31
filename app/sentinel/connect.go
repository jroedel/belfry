package sentinel

import (
	"context"
	"crypto/ecdh"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/dhcp4"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/netconf"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/netprobe"
	"github.com/jroedel/belfry/foundation/seal"
	"github.com/jroedel/belfry/foundation/wifi"
	"github.com/jroedel/belfry/foundation/wpactl"
)

// ConnectStance is the connect stance on Wi-Fi with path: test (docs/04,
// "Connect"): it joins a radio to one of the site's networks the way the
// parameters say, reports every phase of every join, gets an address, and
// runs the passive probes over that radio alone, while the sentinel keeps
// reaching belfry the way it did. It leaves the network when the stance
// ends.
//
// A join that fails doesn't end the stance: wpa_supplicant tries again,
// and each try is reported, which is what an investigation wants to see.
type ConnectStance struct {
	Log *slog.Logger

	// SealKey opens the password a stance carries sealed to this sentinel.
	SealKey *ecdh.PrivateKey

	// Ifaces and Route pick the radio when the parameters don't name one:
	// a wireless interface that doesn't carry the route to belfry.
	Ifaces func() ([]ifaces.Info, error)
	Route  func() (netinfo.Route, error)

	// Settings are the site's, for the probes' targets. Asked rings for a
	// round of them now (check.now), as it does for the passive probes.
	Settings func() wire.Settings
	Asked    *Bell

	// Probing is told of the stance's prober while it runs.
	Probing *Probing

	// Radio opens an interface's wpa_supplicant. Lease and Release are
	// DHCP, Apply puts the address on the interface, Ping is the first
	// traffic, and Probes runs the probes over the joined radio: the real
	// ones unless set.
	Radio   func(ctx context.Context, iface string) (Radio, error)
	Lease   func(ctx context.Context, iface string) (dhcp4.Lease, error)
	Release func(iface string, l dhcp4.Lease) error
	Apply   func(iface string, addr netip.Prefix, gw netip.Addr, metric uint32) (undo func() error, err error)
	Ping    func(ctx context.Context, addr netip.Addr) (time.Duration, error)
	Probes  func(iface string, l dhcp4.Lease) Source

	// AddVLAN makes a VLAN subinterface of a trunk, for a connect via
	// vlan: netconf.AddVLAN unless set.
	AddVLAN func(parent string, id int) (name string, undo func() error, err error)

	// Reached is when belfry last answered the sentinel (the runner's
	// contact), and Moved is called once all traffic has moved onto the
	// new connection, to drop connections made the old way (path: all).
	// Unreachable is how long belfry may stay out of reach over it before
	// the stance reverts: 2 minutes unless set (docs/04, "Connect").
	Reached     func() time.Time
	Moved       func()
	Unreachable time.Duration

	// CtrlDir is where the stance radios' wpa_supplicant keeps its control
	// sockets, and LocalDir where this end's are made (WPACtrlDir and the
	// state directory, outside tests).
	CtrlDir, LocalDir string

	once sync.Once
}

// WPACtrlDir is where the wpa_supplicant `sentinel install` runs for each
// stance radio keeps its control sockets (app/sentinel/service).
const WPACtrlDir = "/run/sentinel-wpa"

func (c *ConnectStance) defaults() {
	c.once.Do(func() {
		if c.Radio == nil {
			c.Radio = func(ctx context.Context, iface string) (Radio, error) {
				return openWPA(ctx, c.CtrlDir, iface, c.LocalDir)
			}
		}
		if c.Lease == nil {
			c.Lease = dhcp4.Get
		}
		if c.Release == nil {
			c.Release = dhcp4.Release
		}
		if c.Apply == nil {
			c.Apply = netconf.Apply
		}
		if c.Ping == nil {
			c.Ping = netprobe.Ping
		}
		if c.Probes == nil {
			c.Probes = c.boundProber
		}
		if c.AddVLAN == nil {
			c.AddVLAN = netconf.AddVLAN
		}
		if c.Ifaces == nil {
			c.Ifaces = ifaces.System().List
		}
	})
}

// boundProber is the passive probes over iface alone: its gateway and DNS
// servers are the lease's, and every probe is bound to it.
func (c *ConnectStance) boundProber(iface string, l dhcp4.Lease) Source {
	on := func(ctx context.Context) context.Context { return netprobe.OnInterface(ctx, iface) }
	client := netprobe.BoundClient(iface)
	resolvers := make([]string, len(l.DNS))
	for i, a := range l.DNS {
		resolvers[i] = a.String()
	}
	return &Prober{
		Log: c.Log, Settings: c.Settings, Asked: c.Asked, FirstRound: true, Probing: c.Probing, ForStance: true,
		Ping: func(ctx context.Context, a netip.Addr) (time.Duration, error) { return netprobe.Ping(on(ctx), a) },
		DNS: func(ctx context.Context, server, name string) (time.Duration, error) {
			return netprobe.DNS(on(ctx), server, name)
		},
		DoT: func(ctx context.Context, server, serverName, name string) (time.Duration, error) {
			return netprobe.DoT(on(ctx), server, serverName, name, nil)
		},
		HTTP: func(ctx context.Context, url string) (netprobe.HTTPResult, error) {
			return netprobe.HTTP(on(ctx), client, url)
		},
		NTP: func(ctx context.Context, server string) (netprobe.NTPResult, error) {
			return netprobe.NTP(on(ctx), server)
		},
		Route:     func() (netinfo.Route, error) { return netinfo.Route{Iface: iface, Gateway: l.Router}, nil },
		Resolvers: func() ([]string, error) { return resolvers, nil },
	}
}

// wpaRadio is a Radio on wpactl: a connection for commands and one that
// hears events.
type wpaRadio struct {
	conn   *wpactl.Conn
	events *wpactl.Events
}

func openWPA(ctx context.Context, ctrlDir, iface, localDir string) (Radio, error) {
	events, err := wpactl.Listen(ctx, ctrlDir, iface, localDir)
	if err != nil {
		return nil, err
	}
	conn, err := wpactl.Dial(ctrlDir, iface, localDir)
	if err != nil {
		events.Close()
		return nil, err
	}
	return wpaRadio{conn: conn, events: events}, nil
}

func (r wpaRadio) Join(ctx context.Context, n wpactl.Network) error {
	_, err := r.conn.Join(ctx, n)
	return err
}
func (r wpaRadio) Next(ctx context.Context) (wpactl.Event, error) { return r.events.Next(ctx) }
func (r wpaRadio) Leave(ctx context.Context) error                { return r.conn.Leave(ctx) }
func (r wpaRadio) Close() error {
	return errors.Join(r.events.Close(), r.conn.Close())
}

// Radio is one interface's wpa_supplicant, as a connect uses it.
type Radio interface {
	Join(ctx context.Context, n wpactl.Network) error
	Next(ctx context.Context) (wpactl.Event, error)
	Leave(ctx context.Context) error
	Close() error
}

// connectParams are a stance's parameters, checked, with the radio chosen.
type connectParams struct {
	wire.ConnectParams
	iface string
}

// Check refuses parameters this sentinel can't connect with, before the
// stance is accepted (stance.go).
func (c *ConnectStance) Check(set wire.StanceSet) error {
	_, err := c.params(set)
	return err
}

func (c *ConnectStance) params(set wire.StanceSet) (connectParams, error) {
	c.defaults()
	var p connectParams
	if err := json.Unmarshal(set.Params, &p.ConnectParams); err != nil {
		return p, fmt.Errorf("its parameters aren't what this sentinel version expects: %v", err)
	}
	if p.Via == "vlan" {
		return c.vlanParams(p)
	}
	switch {
	case p.Via != "wifi":
		return p, fmt.Errorf("this sentinel version connects via wifi or vlan, not %q", p.Via)
	case p.Path != "test" && p.Path != "all":
		return p, fmt.Errorf("this sentinel version connects with path test or all, not %q", p.Path)
	case p.Path == "all" && c.Reached == nil:
		return p, errors.New("this sentinel can't tell here whether belfry is reached over a new connection, so it connects with path test only")
	case p.Network == "" || len(p.Network) > 32:
		return p, errors.New("a network name is 1 to 32 bytes")
	case !slices.Contains([]string{"", "2.4", "5", "6"}, p.Band):
		return p, fmt.Errorf("%q is not a band", p.Band)
	case !slices.Contains([]string{"", "open", "owe", "wpa2-psk", "wpa3-sae", "wpa3-transition"}, p.Security):
		return p, fmt.Errorf("this sentinel can't join a network with security %q", p.Security)
	case !slices.Contains([]string{"", "required", "capable", "off"}, p.PMF):
		return p, fmt.Errorf("%q is not a PMF setting", p.PMF)
	case !slices.Contains([]string{"", "own", "random"}, p.MAC):
		return p, fmt.Errorf("%q is not a MAC setting", p.MAC)
	case needsPassword(p.Security) && len(set.Sealed) == 0:
		return p, errors.New("the network needs a password, and none was sent")
	}

	iface, err := c.radio(p.Iface)
	if err != nil {
		return p, err
	}
	p.iface = iface
	return p, nil
}

// vlanParams checks a connect to a VLAN on a trunk: the trunk is a wired
// interface here, and the VLAN an id.
func (c *ConnectStance) vlanParams(p connectParams) (connectParams, error) {
	switch {
	case p.Path != "test" && p.Path != "all":
		return p, fmt.Errorf("this sentinel version connects with path test or all, not %q", p.Path)
	case p.Path == "all" && c.Reached == nil:
		return p, errors.New("this sentinel can't tell here whether belfry is reached over a new connection, so it connects with path test only")
	case p.VLAN < 1 || p.VLAN > 4094:
		return p, fmt.Errorf("a VLAN's id is from 1 to 4094, not %d", p.VLAN)
	}
	list, err := c.Ifaces()
	if err != nil {
		return p, fmt.Errorf("the interfaces can't be read: %v", err)
	}
	i := slices.IndexFunc(list, func(in ifaces.Info) bool { return in.Name == p.Iface })
	if i < 0 || list[i].Wireless || list[i].VLAN != 0 {
		return p, fmt.Errorf("%q is not a wired interface here that can carry VLANs", p.Iface)
	}
	p.iface = netconf.VLANName(p.Iface, p.VLAN)
	return p, nil
}

func needsPassword(security string) bool {
	return security == "wpa2-psk" || security == "wpa3-sae" || security == "wpa3-transition"
}

// radio is the interface to join with: the one named, which must be
// wireless, or the first wireless one that doesn't carry the route to
// belfry, since path test keeps that route as it is.
func (c *ConnectStance) radio(named string) (string, error) {
	list, err := c.Ifaces()
	if err != nil {
		return "", fmt.Errorf("the interfaces can't be read: %v", err)
	}
	var route netinfo.Route
	if c.Route != nil {
		route, _ = c.Route()
	}
	for _, i := range list {
		switch {
		case !i.Wireless:
		case named != "" && i.Name == named:
			return i.Name, nil
		case named == "" && i.Name != route.Iface:
			return i.Name, nil
		}
	}
	if named != "" {
		return "", fmt.Errorf("there is no Wi-Fi interface %s here", named)
	}
	return "", errors.New("there is no Wi-Fi radio here that doesn't carry the sentinel's own connection")
}

// network is what wpa_supplicant is told to join.
func network(p connectParams, password string) wpactl.Network {
	// Asked for by name (Hidden), which finds a network whether it
	// announces its name or not.
	n := wpactl.Network{SSID: p.Network, Password: password, BSSIDs: p.BSSIDs, RandomMAC: p.MAC == "random", Hidden: true}

	plain, ft := map[string][]string{
		"open": {"NONE"}, "owe": {"OWE"}, "wpa2-psk": {"WPA-PSK"}, "wpa3-sae": {"SAE"}, "wpa3-transition": {"SAE", "WPA-PSK"},
	}, map[string][]string{
		"wpa2-psk": {"FT-PSK"}, "wpa3-sae": {"FT-SAE"}, "wpa3-transition": {"FT-SAE", "FT-PSK"},
	}
	security := p.Security
	if security == "" {
		security = "open"
		if password != "" {
			security = "wpa3-transition"
		}
	}
	switch {
	case p.FT == nil:
		n.KeyMgmt = append(slices.Clone(ft[security]), plain[security]...)
	case *p.FT:
		n.KeyMgmt = ft[security]
	default:
		n.KeyMgmt = plain[security]
	}
	if len(n.KeyMgmt) == 0 {
		n.KeyMgmt = plain[security]
	}

	n.PMF = map[string]int{"off": 0, "": 1, "capable": 1, "required": 2}[p.PMF]
	n.Freqs = bandFreqs(p.Band)
	return n
}

// bandFreqs are the channels' frequencies of a band, in MHz; nil for any.
func bandFreqs(band string) []int {
	var out []int
	add := func(from, to, step int) {
		for f := from; f <= to; f += step {
			out = append(out, f)
		}
	}
	switch band {
	case "2.4":
		add(2412, 2472, 5)
		out = append(out, 2484)
	case "5":
		add(5180, 5885, 20)
	case "6":
		add(5955, 7115, 20)
	}
	return out
}

// Run joins and stays joined until ctx ends, then leaves.
func (c *ConnectStance) Run(ctx context.Context, set wire.StanceSet, emit func(wire.Item)) error {
	p, err := c.params(set)
	if err != nil {
		return err
	}
	if p.Via == "vlan" {
		return c.runVLAN(ctx, p, emit)
	}

	var password string
	if len(set.Sealed) > 0 {
		plain, err := seal.Open(c.SealKey, set.Sealed)
		if err != nil {
			return fmt.Errorf("the network's password couldn't be opened: %v", err)
		}
		password = string(plain)
		clear(plain)
	}

	radio, err := c.Radio(ctx, p.iface)
	if err != nil {
		return fmt.Errorf("%s's wpa_supplicant can't be reached: %v", p.iface, err)
	}
	defer radio.Close()

	j := &joining{c: c, p: p, emit: emit, start: time.Now()}
	defer j.down()
	defer func() {
		// The stance is over, ctx with it: leave with a little time of its own.
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := radio.Leave(lctx); err != nil {
			c.Log.Warn("the network couldn't be left", "iface", p.iface, "err", err)
		}
	}()

	if err := radio.Join(ctx, network(p, password)); err != nil {
		return fmt.Errorf("%s's wpa_supplicant didn't take the network: %v", p.iface, err)
	}
	password = ""

	// With path: all, belfry must be reached over the new connection, or
	// the sentinel goes back to how it was connected (docs/04).
	ctx, give := context.WithCancelCause(ctx)
	defer give(nil)
	if p.Path == "all" {
		go j.watchReach(ctx, give)
	}

	for {
		ev, err := radio.Next(ctx)
		if errors.Is(context.Cause(ctx), errUnreachable) {
			return errUnreachable
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s's wpa_supplicant went away: %v", p.iface, err)
		}
		j.heard(ctx, ev)
	}
}

// runVLAN connects to a VLAN on a trunk: it makes the VLAN's subinterface,
// gets an address by DHCP and starts the probes over it, as a Wi-Fi
// connect does once it is joined; and takes it all down when the stance
// ends. There is no join to follow: a VLAN without an address is tried
// again every 30 seconds, each failure reported as a Wi-Fi one is.
func (c *ConnectStance) runVLAN(ctx context.Context, p connectParams, emit func(wire.Item)) error {
	name, undo, err := c.AddVLAN(p.Iface, p.VLAN)
	if err != nil {
		return fmt.Errorf("VLAN %d couldn't be brought up on %s: %v", p.VLAN, p.Iface, err)
	}
	defer func() {
		if err := undo(); err != nil {
			c.Log.Warn("a VLAN subinterface couldn't be deleted", "iface", name, "err", err)
		}
	}()
	p.iface = name

	j := &joining{c: c, p: p, emit: emit, start: time.Now()}
	defer j.down()

	ctx, give := context.WithCancelCause(ctx)
	defer give(nil)
	if p.Path == "all" {
		go j.watchReach(ctx, give)
	}

	for {
		// Until the probes run: no lease, no address, or no first
		// traffic. up takes down whatever the last try left first.
		if j.stop == nil {
			j.start = time.Now()
			j.up(ctx)
		}
		select {
		case <-ctx.Done():
			if errors.Is(context.Cause(ctx), errUnreachable) {
				return errUnreachable
			}
			return nil
		case <-time.After(vlanRetry):
		}
	}
}

// vlanRetry is how long a connect via vlan waits before asking DHCP again.
var vlanRetry = 30 * time.Second

// joining follows one connect's joins: each attempt's phases, and the
// address and probes while it is joined.
type joining struct {
	c     *ConnectStance
	p     connectParams
	emit  func(wire.Item)
	start time.Time

	attempted                     bool
	authAt, assocAt, associatedAt time.Time
	connectedAt                   time.Time
	bssid                         string

	undo func() error
	// routed is when the route over the connection went on, in Unix
	// nanoseconds, 0 while it is off: watchReach reads it.
	routed atomic.Int64
	lease  dhcp4.Lease
	leased bool
	stop   context.CancelFunc
	probes sync.WaitGroup
}

func (j *joining) event(typ string, body map[string]any) {
	b, _ := json.Marshal(body)
	j.emit(wire.Item{Kind: wire.KindEvent.String(), Type: typ, Iface: j.p.iface, Body: b})
}

func (j *joining) phase(name string, since, now time.Time) {
	if since.IsZero() {
		since = j.start
	}
	j.event("join.phase", map[string]any{"phase": name, "ms": now.Sub(since).Milliseconds(), "status": "ok"})
}

func (j *joining) failed(phase, reason string, now time.Time) {
	j.event("join.failed", map[string]any{"phase": phase, "reason": reason, "after_ms": now.Sub(j.start).Milliseconds()})
	j.again(now)
}

// again starts over: the supplicant tries the next attempt by itself.
func (j *joining) again(now time.Time) {
	j.attempted, j.authAt, j.assocAt, j.associatedAt, j.bssid, j.start = false, time.Time{}, time.Time{}, time.Time{}, "", now
}

func (j *joining) attempt(ev wpactl.Event) {
	if j.attempted {
		return
	}
	j.attempted, j.bssid = true, ev.BSSID
	j.event("join.attempt", map[string]any{"network": j.p.Network, "bssid": ev.BSSID, "band": wifi.Band(ev.FreqMHz)})
}

func (j *joining) heard(ctx context.Context, ev wpactl.Event) {
	now := ev.At
	if now.IsZero() {
		now = time.Now()
	}
	switch ev.Kind {
	case wpactl.Authenticating:
		j.attempt(ev)
		j.authAt = now
	case wpactl.Associating:
		j.attempt(ev)
		if !j.authAt.IsZero() {
			j.phase("auth", j.authAt, now)
		}
		j.assocAt = now
	case wpactl.Associated:
		j.attempt(ev)
		j.phase("assoc", j.assocAt, now)
		j.associatedAt = now
	case wpactl.Connected:
		j.attempt(ev)
		j.phase("handshake", j.associatedAt, now)
		j.connectedAt = now
		j.up(ctx)
	case wpactl.AuthRejected:
		j.failed("auth", "status "+strconv.Itoa(ev.Status), now)
	case wpactl.AssocRejected:
		j.failed("assoc", "status "+strconv.Itoa(ev.Status), now)
	case wpactl.TempDisabled:
		j.failed("handshake", ev.Reason, now)
	case wpactl.NotFound:
		j.failed("auth", "network not found", now)
	case wpactl.Disconnected:
		if j.connectedAt.IsZero() {
			if j.attempted {
				j.failed("handshake", "reason "+ev.Reason, now)
			}
			return
		}
		j.event("join.disconnected", map[string]any{
			"bssid": ev.BSSID, "reason": ev.Reason, "after_ms": now.Sub(j.connectedAt).Milliseconds(),
			"phase": "post_handshake", "locally_generated": ev.Locally,
		})
		j.down()
		j.connectedAt = time.Time{}
		j.again(now)
	}
}

// up gets an address, puts it on the radio, waits for the first traffic
// through it, and starts the probes over it.
func (j *joining) up(ctx context.Context) {
	j.down()
	c, iface := j.c, j.p.iface

	asked := time.Now()
	lease, err := c.Lease(ctx, iface)
	if err != nil {
		j.failed("dhcp", err.Error(), time.Now())
		return
	}
	j.lease, j.leased = lease, true
	j.phase("dhcp", asked, time.Now())

	metric := uint32(netconf.TestMetric)
	if j.p.Path == "all" {
		metric = netconf.AllMetric
	}
	undo, err := c.Apply(iface, lease.Addr, lease.Router, metric)
	if err != nil {
		j.failed("dhcp", "the address couldn't be put on "+iface+": "+err.Error(), time.Now())
		return
	}
	j.undo = undo
	j.routed.Store(time.Now().UnixNano())
	if j.p.Path == "all" && c.Moved != nil {
		c.Moved()
	}

	if lease.Router.IsValid() {
		sent := time.Now()
		var err error
		for range 3 {
			if _, err = c.Ping(netprobe.OnInterface(ctx, iface), lease.Router); err == nil || ctx.Err() != nil {
				break
			}
		}
		if err != nil {
			if ctx.Err() == nil {
				j.failed("first_traffic", err.Error(), time.Now())
			}
			return
		}
		j.phase("first_traffic", sent, time.Now())
	}

	src := c.Probes(iface, lease)
	pctx, stop := context.WithCancel(ctx)
	j.stop = stop
	j.probes.Go(func() {
		stamp := func(it wire.Item) {
			if it.Kind == wire.KindObservation.String() {
				it.Stance = wire.StanceConnect.String()
			}
			j.emit(it)
		}
		if err := src.Run(pctx, stamp); err != nil && pctx.Err() == nil {
			c.Log.Warn("the probes over the connection stopped", "iface", iface, "err", err)
		}
	})
}

// down stops the probes and takes the address off, if they are there.
func (j *joining) down() {
	if j.stop != nil {
		j.stop()
		j.probes.Wait()
		j.stop = nil
	}
	if j.undo != nil {
		j.routed.Store(0)
		if err := j.undo(); err != nil {
			j.c.Log.Warn("the connection's address couldn't be taken off", "iface", j.p.iface, "err", err)
		}
		j.undo = nil
	}
	if j.leased {
		if err := j.c.Release(j.p.iface, j.lease); err != nil {
			j.c.Log.Info("the DHCP lease couldn't be given back; it will run out", "iface", j.p.iface, "err", err)
		}
		j.leased = false
	}
}

// errUnreachable ends a path: all connect over which belfry wasn't
// reached; the stance reverts, as unreachable (stance.go).
var errUnreachable = errors.New("belfry wasn't reached over the new connection")

// watchReach gives up the stance, as unreachable, once the route over the
// connection has been on for Unreachable without belfry answering since.
// Leaving takes the route off, and the sentinel reaches belfry the way it
// did before, with the stance's events.
func (j *joining) watchReach(ctx context.Context, give context.CancelCauseFunc) {
	limit := j.c.Unreachable
	if limit <= 0 {
		limit = unreachableAfter
	}
	tick := time.NewTicker(min(limit/10, 5*time.Second))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		routed := j.routed.Load()
		if routed == 0 {
			continue
		}
		since := time.Unix(0, routed)
		if time.Since(since) > limit && !j.c.Reached().After(since) {
			j.c.Log.Warn("belfry wasn't reached over the new connection; going back", "iface", j.p.iface, "after", limit)
			give(errUnreachable)
			return
		}
	}
}

// unreachableAfter is how long a path: all connect may go without
// reaching belfry (docs/04).
const unreachableAfter = 2 * time.Minute
