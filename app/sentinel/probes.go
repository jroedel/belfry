package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/netprobe"
)

// The passive probes' cadences (docs/04, "Passive").
const (
	gatewayEvery = 10 * time.Second
	probeEvery   = time.Minute
	clockEvery   = 15 * time.Minute

	// failAfter is how many failures in a row make a target failing: half
	// a minute for the gateway, three minutes for the rest. One lost
	// packet or one slow answer is not an event.
	failAfter = 3
)

// gatewayTarget is the Target of the gateway's items, which the site's
// settings don't name: it is whatever the link's default route says.
const gatewayTarget = "gateway"

// Prober is the passive probes, as a Source. Each round it reads the
// targets from Settings, so new settings take effect at the next round.
type Prober struct {
	Log      *slog.Logger
	Settings func() wire.Settings

	// The probes, and where the link's own gateway and DNS servers come
	// from: netprobe and netinfo unless set. Tests set them.
	Ping      func(ctx context.Context, addr netip.Addr) (time.Duration, error)
	DNS       func(ctx context.Context, server, name string) (time.Duration, error)
	DoT       func(ctx context.Context, server, serverName, name string) (time.Duration, error)
	HTTP      func(ctx context.Context, url string) (netprobe.HTTPResult, error)
	NTP       func(ctx context.Context, server string) (netprobe.NTPResult, error)
	Route     func() (netinfo.Route, error)
	Resolvers func() ([]string, error)

	// Cadences, docs/04's unless set.
	GatewayEvery, Every, ClockEvery time.Duration

	// Asked rings for a round now (check.now). FirstRound runs the first
	// round at once rather than after Every: a connect stance's first
	// probes are wanted as soon as it has joined (docs/04, "Connect").
	// Either round ends with a check.ran event, which also sends what the
	// round found within seconds.
	Asked      *Bell
	FirstRound bool

	// Probing is where the runner reads what is failing now, and ForStance
	// is set on a stance's prober. That one ends while the sentinel goes
	// on, so it leaves Probing and reports what was still failing as
	// stopped. The passive one ends only with the sentinel, which will
	// probe the same targets when it is back: reporting them stopped
	// would clear alerts that are still true.
	Probing   *Probing
	ForStance bool

	mu      sync.Mutex
	state   map[probed]*targetState
	missing map[string]bool // abilities already reported missing

	// What failingNow needs: the targets of the last round and the time
	// servers, whether the link's own DNS servers have been read (or
	// never can be here), and whether the gateway can't be pinged here.
	targets   []probed
	ownKnown  bool
	noGateway bool
}

// probed is a target as one probe tries it: one server can be probed for
// both DNS and time.
type probed struct{ probe, target string }

// targetState is how one target has been doing.
type targetState struct {
	fails   int
	failing bool
	portal  bool

	// answered is whether it has answered since the prober started, and
	// failingAt when it became failing.
	answered  bool
	failingAt time.Time

	// failingOn is the interface the probe.failing event named, which
	// probe.recovered names again. belfry keys a probe's episode by
	// interface, probe and target, so the recovery has to name the
	// failure's interface to end it. The two can differ: a probe that
	// failed with no route at all (the link not up yet after a reboot)
	// has no interface, and recovers on wlan0 once there is one. Named
	// apart, the failure's alert never cleared (#76).
	failingOn string
}

func (p *Prober) Name() string { return "probes" }

func (p *Prober) defaults() {
	if p.Ping == nil {
		p.Ping = netprobe.Ping
	}
	if p.DNS == nil {
		p.DNS = netprobe.DNS
	}
	if p.DoT == nil {
		p.DoT = func(ctx context.Context, server, serverName, name string) (time.Duration, error) {
			return netprobe.DoT(ctx, server, serverName, name, nil)
		}
	}
	if p.HTTP == nil {
		// A transport of its own, with no proxy and no reused
		// connection, so each probe measures a fresh request the way a
		// phone joining the network makes one.
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		p.HTTP = func(ctx context.Context, url string) (netprobe.HTTPResult, error) {
			return netprobe.HTTP(ctx, client, url)
		}
	}
	if p.NTP == nil {
		p.NTP = netprobe.NTP
	}
	if p.Route == nil {
		p.Route = netinfo.DefaultRoute
	}
	if p.Resolvers == nil {
		p.Resolvers = netinfo.Resolvers
	}
	if p.GatewayEvery <= 0 {
		p.GatewayEvery = gatewayEvery
	}
	if p.Every <= 0 {
		p.Every = probeEvery
	}
	if p.ClockEvery <= 0 {
		p.ClockEvery = clockEvery
	}
	p.state = make(map[probed]*targetState)
	p.missing = make(map[string]bool)
}

// Run probes until ctx ends. The gateway is pinged every GatewayEvery and
// summarised each round; the rest are probed once a round, and the clock
// every ClockEvery, starting at once.
//
// When ctx ends, a stance's prober reports the targets still failing as
// stopped (ForStance): nothing will see them recover.
func (p *Prober) Run(ctx context.Context, emit func(wire.Item)) error {
	p.defaults()
	p.Probing.join(p)
	if p.ForStance {
		defer p.Probing.leave(p)
		defer p.stopped(emit, "the probes ended", func(probed) bool { return true })
	}

	gwTick := time.NewTicker(p.GatewayEvery)
	defer gwTick.Stop()
	roundTick := time.NewTicker(p.Every)
	defer roundTick.Stop()
	clockTick := time.NewTicker(p.ClockEvery)
	defer clockTick.Stop()

	var (
		gw    samples
		lost  int
		route netinfo.Route
	)

	ping := func() {
		r, err := p.Route()
		if err != nil {
			p.reportMissing("gateway", "the default gateway can't be read here", err)
			if errors.Is(err, errors.ErrUnsupported) {
				p.withoutGateway()
			}
			return
		}
		route = r

		took, err := p.Ping(ctx, r.Gateway)
		if errors.Is(err, netprobe.ErrNoICMP) {
			p.reportMissing("icmp", "the gateway can't be pinged", err)
			p.withoutGateway()
			return
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			lost++
			p.failed(emit, "gw", gatewayTarget, r.Iface, err)
			return
		}
		gw.add(ms(took))
		p.succeeded(emit, "gw", gatewayTarget)
	}

	round := func() {
		if gw.n > 0 || lost > 0 {
			if gw.n > 0 {
				emit(gw.item("probe.gw.ms", gatewayTarget, route.Iface))
			}
			var loss samples
			loss.add(100 * float64(lost) / float64(gw.n+lost))
			emit(loss.item("probe.gw.loss_pct", gatewayTarget, route.Iface))
		}
		gw, lost = samples{}, 0

		p.round(ctx, emit, route.Iface)
	}

	// ran says a round that was wanted at once is over, as an event, so
	// it goes to belfry within seconds with what the round found.
	ran := func(why string) {
		if ctx.Err() == nil {
			emit(event("check.ran", "", route.Iface, map[string]string{"why": why}))
		}
	}

	ping()
	if p.FirstRound {
		round()
		ran("first")
		roundTick.Reset(p.Every)
	}
	p.clock(ctx, emit, route.Iface)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-gwTick.C:
			ping()
		case <-roundTick.C:
			round()
		case <-clockTick.C:
			p.clock(ctx, emit, route.Iface)
		case <-p.Asked.Rung():
			ping()
			round()
			ran("asked")
			roundTick.Reset(p.Every)
		}
	}
}

// round probes every DNS, DoT and HTTP target once, at the same time: a
// round of eight slow targets in turn could outlast the minute.
func (p *Prober) round(ctx context.Context, emit func(wire.Item), iface string) {
	probes := p.Settings().Probes

	dns, ownKnown := probes.DNS, false
	if own, err := p.Resolvers(); err != nil {
		p.reportMissing("resolvers", "the link's own DNS servers can't be read here", err)
		ownKnown = errors.Is(err, errors.ErrUnsupported)
	} else {
		// Named as the settings name a server: without the usual port.
		for i, s := range own {
			if host, port, err := net.SplitHostPort(s); err == nil && port == "53" {
				own[i] = host
			}
		}
		dns = append(own, dns...)
		// A stance's come from its lease, so none there means none.
		ownKnown = len(own) > 0 || p.ForStance
	}
	p.probing(probes, unique(dns), ownKnown)

	// A target no longer probed is forgotten. While the link's own DNS
	// servers can't be read, or there are none because the link is down,
	// a DNS server may be one of those, so none is.
	p.stopped(emit, "no longer a probe target", func(t probed) bool {
		switch t.probe {
		case "dns":
			return ownKnown && !slices.Contains(dns, t.target)
		case "dot":
			return !slices.Contains(probes.DoT, t.target)
		case "http":
			return !slices.Contains(probes.HTTP, t.target)
		case "ntp":
			return !slices.Contains(probes.NTP, t.target)
		}
		return false
	})

	var wg sync.WaitGroup
	for _, server := range unique(dns) {
		wg.Go(func() {
			took, err := p.DNS(ctx, withPort(server, "53"), probes.DNSName)
			p.result(ctx, emit, "dns", server, iface, took, err)
		})
	}
	for _, server := range probes.DoT {
		wg.Go(func() {
			host, _, err := net.SplitHostPort(server)
			if err != nil {
				host = server
			}
			took, err := p.DoT(ctx, withPort(server, "853"), host, probes.DNSName)
			p.result(ctx, emit, "dot", server, iface, took, err)
		})
	}
	for _, url := range probes.HTTP {
		wg.Go(func() {
			res, err := p.HTTP(ctx, url)
			if err == nil && res.Status != http.StatusNoContent {
				p.portal(emit, url, iface, res)
				err = errors.New("answered " + strconv.Itoa(res.Status) + ", not 204")
			} else if err == nil {
				p.noPortal(url)
			}
			p.result(ctx, emit, "http", url, iface, res.Took, err)
		})
	}
	wg.Wait()
}

// clock compares this machine's clock with each time server's.
func (p *Prober) clock(ctx context.Context, emit func(wire.Item), iface string) {
	var wg sync.WaitGroup
	for _, server := range p.Settings().Probes.NTP {
		wg.Go(func() {
			res, err := p.NTP(ctx, withPort(server, "123"))
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				p.failed(emit, "ntp", server, iface, err)
				return
			}
			p.succeeded(emit, "ntp", server)

			var s samples
			s.add(ms(res.Offset))
			emit(s.item("clock.offset_ms", server, iface))
		})
	}
	wg.Wait()
}

// result records one probe of a DNS, DoT or HTTP target: an observation
// of its time when it answered, and the failing and recovered events.
func (p *Prober) result(ctx context.Context, emit func(wire.Item), probe, target, iface string, took time.Duration, err error) {
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		p.failed(emit, probe, target, iface, err)
		return
	}
	p.succeeded(emit, probe, target)

	var s samples
	s.add(ms(took))
	emit(s.item("probe."+probe+".ms", target, iface))
}

// probing records what this round probes, for failingNow. Once the link's
// own DNS servers have been read they stay known: while the link is down
// and names none, the ones that were failing are still held as failing.
func (p *Prober) probing(probes wire.Probes, dns []string, ownKnown bool) {
	var targets []probed
	for probe, list := range map[string][]string{"dns": dns, "dot": probes.DoT, "http": probes.HTTP, "ntp": probes.NTP} {
		for _, target := range list {
			targets = append(targets, probed{probe, target})
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.targets, p.ownKnown = targets, p.ownKnown || ownKnown
}

func (p *Prober) withoutGateway() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.noGateway = true
}

func (p *Prober) target(probe, target string) *targetState {
	key := probed{probe, target}
	st, ok := p.state[key]
	if !ok {
		st = &targetState{}
		p.state[key] = st
	}
	return st
}

// failed counts a failure, and reports probe.failing when it is the one
// that makes failAfter in a row.
func (p *Prober) failed(emit func(wire.Item), probe, target, iface string, err error) {
	p.mu.Lock()
	st := p.target(probe, target)
	st.fails++
	now := st.fails == failAfter
	if now {
		st.failing, st.failingOn, st.failingAt = true, iface, time.Now()
	}
	p.mu.Unlock()

	if now {
		emit(event("probe.failing", target, iface, map[string]string{"probe": probe, "error": err.Error()}))
	}
}

// succeeded clears the count, and reports probe.recovered for a target
// that was failing, on the interface its failure was reported on rather
// than the one it answered on (targetState.failingOn).
func (p *Prober) succeeded(emit func(wire.Item), probe, target string) {
	p.mu.Lock()
	st := p.target(probe, target)
	was, on := st.failing, st.failingOn
	st.fails, st.failing, st.failingOn, st.answered = 0, false, "", true
	p.mu.Unlock()

	if was {
		emit(event("probe.recovered", target, on, map[string]string{"probe": probe}))
	}
}

// stopped forgets the targets gone says are no longer probed, and reports
// probe.stopped for each that was failing, on the interface its failure
// was reported on. Nothing else would end its episode: a target that isn't
// probed never recovers, and its alert stayed open for good (#76).
func (p *Prober) stopped(emit func(wire.Item), why string, gone func(probed) bool) {
	var items []wire.Item
	p.mu.Lock()
	for t, st := range p.state {
		if !gone(t) {
			continue
		}
		delete(p.state, t)
		if st.failing {
			items = append(items, event("probe.stopped", t.target, st.failingOn, map[string]string{"probe": t.probe, "why": why}))
		}
	}
	p.mu.Unlock()

	for _, it := range items {
		emit(it)
	}
}

// portal reports probe.captive_portal when an HTTP target that answered
// 204 starts answering something else (docs/07). It is reported once, not
// every minute it lasts.
func (p *Prober) portal(emit func(wire.Item), url, iface string, res netprobe.HTTPResult) {
	p.mu.Lock()
	st := p.target("http", url)
	was := st.portal
	st.portal = true
	p.mu.Unlock()

	if !was {
		emit(event("probe.captive_portal", url, iface, map[string]string{
			"status": strconv.Itoa(res.Status), "location": res.Location,
		}))
	}
}

func (p *Prober) noPortal(url string) {
	p.mu.Lock()
	p.target("http", url).portal = false
	p.mu.Unlock()
}

// reportMissing logs once that an ability is missing on this machine
// (belfry-architecture: reported, never simulated).
func (p *Prober) reportMissing(ability, msg string, err error) {
	p.mu.Lock()
	seen := p.missing[ability]
	p.missing[ability] = true
	p.mu.Unlock()

	if !seen {
		p.Log.Warn(msg+"; the probes that need it are skipped", "err", err)
	}
}

func event(typ, target, iface string, body map[string]string) wire.Item {
	b, _ := json.Marshal(body)
	return wire.Item{Kind: wire.KindEvent.String(), Type: typ, Target: target, Iface: iface, Body: b}
}

// samples summarises a metric's values over a round.
type samples struct {
	n                   int
	min, max, sum, last float64
}

func (s *samples) add(v float64) {
	if s.n == 0 || v < s.min {
		s.min = v
	}
	if s.n == 0 || v > s.max {
		s.max = v
	}
	s.n++
	s.sum += v
	s.last = v
}

func (s samples) item(metric, target, iface string) wire.Item {
	return wire.Item{
		Kind: wire.KindObservation.String(), Metric: metric, Target: target, Iface: iface, Stance: "passive",
		N: s.n, Min: s.min, Max: s.max, Mean: s.sum / float64(s.n), Last: s.last,
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// withPort adds port to an address or host that has none.
func withPort(target, port string) string {
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target
	}
	if a, err := netip.ParseAddr(target); err == nil {
		return net.JoinHostPort(a.String(), port)
	}
	return net.JoinHostPort(target, port)
}

func unique(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
