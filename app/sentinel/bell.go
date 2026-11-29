package sentinel

import "sync"

// Bell asks whatever listens for it to do its work now: check.now rings
// the probers' and scan.now the scanner's (docs/05, "Commands"). Each ring
// wakes every listener at that moment, the passive prober and a connect
// stance's prober alike, and one that isn't listening misses it, which is
// right for "now". A nil Bell never rings.
type Bell struct {
	mu sync.Mutex
	ch chan struct{}
}

// Rung is closed at the next Ring. Take it before waiting, each time: a
// channel is closed once.
func (b *Bell) Rung() <-chan struct{} {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch == nil {
		b.ch = make(chan struct{})
	}
	return b.ch
}

// Ring wakes everyone waiting on Rung.
func (b *Bell) Ring() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch != nil {
		close(b.ch)
		b.ch = nil
	}
}
