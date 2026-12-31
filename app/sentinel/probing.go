package sentinel

import (
	"slices"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Probing is the probers running now: the passive one, and a connect
// stance's while it runs. The runner reads what is failing from it for
// every batch, so belfry follows what is true now and not only the events
// that began and ended it, which a crash or a power cut can lose
// (docs/05, "What is sent").
//
// A nil Probing has none, as a sentinel replaying a fixture does.
type Probing struct {
	mu      sync.Mutex
	probers []*Prober
}

func (b *Probing) join(p *Prober) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probers = append(b.probers, p)
}

func (b *Probing) leave(p *Prober) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probers = slices.DeleteFunc(b.probers, func(o *Prober) bool { return o == p })
}

// Failing is every target failing now, as of now by belfry's clock. It is
// nil, which a batch leaves out, while any prober can't say yet: belfry
// takes a target that isn't listed as one that isn't failing.
func (b *Probing) Failing(now time.Time) []wire.FailingProbe {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.probers) == 0 {
		return nil
	}

	out := []wire.FailingProbe{}
	for _, p := range b.probers {
		failing, ok := p.failingNow(now)
		if !ok {
			return nil
		}
		out = append(out, failing...)
	}
	return out
}

// failingNow is the prober's failing targets, and whether it has tried
// everything it probes for long enough to say: each target has answered
// once, or failed failAfter times in a row, since it started. Before that,
// a target failing all along would look like one that isn't.
func (p *Prober) failingNow(now time.Time) ([]wire.FailingProbe, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.ownKnown {
		return nil, false
	}
	want := p.targets
	if !p.noGateway {
		want = append(slices.Clone(want), probed{"gw", gatewayTarget})
	}
	for _, t := range want {
		if st := p.state[t]; st == nil || !st.answered && !st.failing {
			return nil, false
		}
	}

	var out []wire.FailingProbe
	for t, st := range p.state {
		if st.failing {
			// Its age is measured on this machine's clock and taken from
			// belfry's time, which may be hours from it (docs/05).
			out = append(out, wire.FailingProbe{Probe: t.probe, Target: t.target, Iface: st.failingOn, Since: now.Add(-time.Since(st.failingAt)).UTC()})
		}
	}
	return out, true
}
