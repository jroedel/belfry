package sentinel

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/netconf"
	"github.com/jroedel/belfry/foundation/netprobe"
	"github.com/jroedel/belfry/foundation/seal"
	"github.com/jroedel/belfry/foundation/wifi"
	"github.com/jroedel/belfry/foundation/wpactl"
)

// JoinLoopStance joins a network and leaves it again, over and over, with
// one or two settings, and reports each join's phases as a test item of
// its run (docs/04, "Join loop"). It answers "does fast roaming off join
// faster?" with twenty tries each rather than one. It finishes by itself
// when the joins are done, with a test.finished event that sums them up.
//
// It joins as a connect does, on a radio the sentinel has to spare, with
// the same wpa_supplicant, DHCP, address and first ping: C holds them.
// Each join is followed to its first traffic, then the lease is given
// back and the network left, so every join starts from nothing.
type JoinLoopStance struct {
	C *ConnectStance

	// JoinTimeout bounds one join, from asking to its first traffic: 20
	// seconds unless set.
	JoinTimeout time.Duration

	// second is how long a second of the gap between joins is; tests make
	// it shorter.
	second time.Duration
}

// Bounds on a join loop (docs/08: up to two settings, 20 joins each, at
// least 5 seconds apart).
const (
	maxJoinSettings = 2
	maxJoins        = 20
	minJoinGap      = 5
	maxJoinGap      = 300
	joinTimeout     = 20 * time.Second
)

// loopParams are a join loop's parameters, checked, with the radio chosen.
type loopParams struct {
	wire.JoinLoopParams
	iface string
}

// Check refuses a join loop this sentinel can't run, before it is
// accepted (stance.go).
func (l *JoinLoopStance) Check(set wire.StanceSet) error {
	_, err := l.params(set)
	return err
}

func (l *JoinLoopStance) params(set wire.StanceSet) (loopParams, error) {
	l.C.defaults()
	var p loopParams
	if err := json.Unmarshal(set.Params, &p.JoinLoopParams); err != nil {
		return p, fmt.Errorf("its parameters aren't what this sentinel version expects: %v", err)
	}
	switch {
	case p.Run == "":
		return p, errors.New("a join loop names its test run")
	case p.Network == "" || len(p.Network) > 32:
		return p, errors.New("a network name is 1 to 32 bytes")
	case len(p.Settings) == 0 || len(p.Settings) > maxJoinSettings:
		return p, fmt.Errorf("a join loop has 1 or %d settings", maxJoinSettings)
	case p.Joins < 1 || p.Joins > maxJoins:
		return p, fmt.Errorf("a join loop joins 1 to %d times with each setting", maxJoins)
	case p.Gap < minJoinGap || p.Gap > maxJoinGap:
		return p, fmt.Errorf("joins are %d to %d seconds apart", minJoinGap, maxJoinGap)
	}
	for _, s := range p.Settings {
		// A connect's own checks, setting by setting.
		cp := wire.ConnectParams{Via: "wifi", Network: p.Network, Band: s.Band, Security: s.Security, PMF: s.PMF, MAC: s.MAC, Path: "test"}
		b, _ := json.Marshal(cp)
		if _, err := l.C.params(wire.StanceSet{Params: b, Sealed: set.Sealed}); err != nil {
			return p, fmt.Errorf("setting %q: %v", s.Name, err)
		}
	}
	iface, err := l.C.radio(p.Iface)
	if err != nil {
		return p, err
	}
	p.iface = iface
	return p, nil
}

// Run joins with each setting in turn, Joins times each, then says how it
// went with test.finished. Stopped early (its end, or a person), it still
// sums up what it did.
func (l *JoinLoopStance) Run(ctx context.Context, set wire.StanceSet, emit func(wire.Item)) error {
	p, err := l.params(set)
	if err != nil {
		return err
	}
	var password string
	if len(set.Sealed) > 0 {
		plain, err := seal.Open(l.C.SealKey, set.Sealed)
		if err != nil {
			return fmt.Errorf("the network's password couldn't be opened: %v", err)
		}
		password = string(plain)
		clear(plain)
	}

	radio, err := l.C.Radio(ctx, p.iface)
	if err != nil {
		return fmt.Errorf("%s's wpa_supplicant can't be reached: %v", p.iface, err)
	}
	defer radio.Close()

	var results []wire.JoinResult
	defer func() {
		emit(loopFinished(p, results, ctx.Err() != nil))
	}()

	for _, s := range p.Settings {
		cp := connectParams{
			Via: "wifi", Network: p.Network, Iface: p.iface, BSSIDs: p.BSSIDs,
			Band: s.Band, Security: s.Security, FT: s.FT, PMF: s.PMF, MAC: s.MAC, Path: "test", iface: p.iface}
		n := network(cp, password)
		for i := range p.Joins {
			if i > 0 || len(results) > 0 {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(time.Duration(p.Gap) * cmp.Or(l.second, time.Second)):
				}
			}
			r := l.join(ctx, radio, n, p.iface)
			if ctx.Err() != nil {
				return nil
			}
			r.Setting, r.N = s.Name, i+1
			results = append(results, r)
			body, _ := json.Marshal(r)
			emit(wire.Item{Kind: wire.KindTest.String(), Type: "join", Iface: p.iface, Run: p.Run, Stance: wire.StanceJoinLoop.String(), Body: body})
		}
	}
	return nil
}

// join joins once, as far as it gets, and leaves again.
func (l *JoinLoopStance) join(ctx context.Context, radio Radio, n wpactl.Network, iface string) wire.JoinResult {
	c := l.C
	r := wire.JoinResult{Phases: map[string]int{}}
	start := time.Now()
	jctx, cancel := context.WithTimeout(ctx, cmp.Or(l.JoinTimeout, joinTimeout))
	defer cancel()
	defer func() {
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := radio.Leave(lctx); err != nil {
			c.Log.Warn("the network couldn't be left", "iface", iface, "err", err)
		}
	}()

	phase, since := "auth", start
	done := func(name string, now time.Time) {
		r.Phases[name] = int(now.Sub(since).Milliseconds())
		since = now
	}
	fail := func(reason string) wire.JoinResult {
		if jctx.Err() != nil && ctx.Err() == nil {
			reason = "no answer within " + cmp.Or(l.JoinTimeout, joinTimeout).String()
		}
		r.Failed, r.Reason, r.TotalMS = phase, reason, int(time.Since(start).Milliseconds())
		return r
	}

	if err := radio.Join(jctx, n); err != nil {
		return fail("wpa_supplicant didn't take the network: " + err.Error())
	}

	attempted := false
	for connected := false; !connected; {
		ev, err := radio.Next(jctx)
		if err != nil {
			return fail(err.Error())
		}
		now := cmp.Or(ev.At, time.Now())
		switch ev.Kind {
		case wpactl.Authenticating:
			attempted, since = true, now
			r.BSSID, r.Band = ev.BSSID, wifi.Band(ev.FreqMHz)
		case wpactl.Associating:
			if attempted {
				done("auth", now)
			}
			attempted, phase, since = true, "assoc", now
			r.BSSID = cmp.Or(r.BSSID, ev.BSSID)
			r.Band = cmp.Or(r.Band, wifi.Band(ev.FreqMHz))
		case wpactl.Associated:
			done("assoc", now)
			phase = "handshake"
		case wpactl.Connected:
			done("handshake", now)
			connected = true
		case wpactl.AuthRejected:
			return fail("status " + strconv.Itoa(ev.Status))
		case wpactl.AssocRejected:
			phase = "assoc"
			return fail("status " + strconv.Itoa(ev.Status))
		case wpactl.TempDisabled:
			phase = "handshake"
			return fail(ev.Reason)
		case wpactl.NotFound:
			return fail("network not found")
		case wpactl.Disconnected:
			// One left over from the join before is not this one's.
			if attempted {
				return fail("reason " + ev.Reason)
			}
		}
	}

	phase = "dhcp"
	lease, err := c.Lease(jctx, iface)
	if err != nil {
		return fail(err.Error())
	}
	defer func() {
		if err := c.Release(iface, lease); err != nil {
			c.Log.Info("the DHCP lease couldn't be given back; it will run out", "iface", iface, "err", err)
		}
	}()
	undo, err := c.Apply(iface, lease.Addr, lease.Router, netconf.TestMetric)
	if err != nil {
		return fail("the address couldn't be put on " + iface + ": " + err.Error())
	}
	defer func() {
		if err := undo(); err != nil {
			c.Log.Warn("the address couldn't be taken off", "iface", iface, "err", err)
		}
	}()
	done("dhcp", time.Now())

	if lease.Router.IsValid() {
		phase = "first_traffic"
		var err error
		for range 3 {
			if _, err = c.Ping(netprobe.OnInterface(jctx, iface), lease.Router); err == nil || jctx.Err() != nil {
				break
			}
		}
		if err != nil {
			return fail(err.Error())
		}
		done("first_traffic", time.Now())
	}
	r.TotalMS = int(time.Since(start).Milliseconds())
	return r
}

// loopSummary is one setting's results in test.finished.
type loopSummary struct {
	Name     string         `json:"name"`
	Joins    int            `json:"joins"`
	OK       int            `json:"ok"`
	FailedIn map[string]int `json:"failed_in,omitzero"`
	// MedianMS is the median of each phase, and of the whole join, over
	// the joins that got through.
	MedianMS map[string]int `json:"median_ms,omitzero"`
}

// loopFinished is the test.finished event that sums a join loop up.
func loopFinished(p loopParams, results []wire.JoinResult, stopped bool) wire.Item {
	var settings []loopSummary
	for _, s := range p.Settings {
		sum := loopSummary{Name: s.Name}
		times := map[string][]int{}
		for _, r := range results {
			if r.Setting != s.Name {
				continue
			}
			sum.Joins++
			if r.Failed != "" {
				if sum.FailedIn == nil {
					sum.FailedIn = map[string]int{}
				}
				sum.FailedIn[r.Failed]++
				continue
			}
			sum.OK++
			times["total"] = append(times["total"], r.TotalMS)
			for phase, ms := range r.Phases {
				times[phase] = append(times[phase], ms)
			}
		}
		for phase, list := range times {
			if sum.MedianMS == nil {
				sum.MedianMS = map[string]int{}
			}
			slices.Sort(list)
			sum.MedianMS[phase] = list[len(list)/2]
		}
		settings = append(settings, sum)
	}
	body, _ := json.Marshal(map[string]any{"run": p.Run, "settings": settings, "stopped": stopped})
	return wire.Item{Kind: wire.KindEvent.String(), Type: "test.finished", Iface: p.iface, Run: p.Run, Body: body}
}
