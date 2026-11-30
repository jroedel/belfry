package sentinel

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/led"
)

func TestLEDState(t *testing.T) {
	r := &Runner{}
	now := time.Now()
	r.contact()

	check := func(what string, wantC led.Colour, wantBlink time.Duration) {
		t.Helper()
		if c, b := r.LEDState(now); c != wantC || b != wantBlink {
			t.Errorf("%s: %+v blinking every %v, want %+v every %v", what, c, b, wantC, wantBlink)
		}
	}

	check("passive", led.Green, 0)

	r.active = &running{set: wire.StanceSet{Stance: wire.StanceConnect, Until: now.Add(10 * time.Minute)}}
	check("a stance", led.Amber, slowBlink)
	r.active.set.Until = now.Add(50 * time.Second)
	check("its last minute", led.Amber, fastBlink)

	// belfry out of reach outranks the stance: the person at the box
	// needs to know first that nothing reaches belfry.
	r.lastContact.Store(now.Add(-6 * time.Minute).UnixNano())
	check("belfry out of reach", led.Red, 0)
	r.active = nil
	check("belfry out of reach, passive", led.Red, 0)
	r.lastContact.Store(now.Add(-4 * time.Minute).UnixNano())
	check("four minutes is not yet", led.Green, 0)
}

// fakeLight records what it was asked to show.
type fakeLight struct {
	mu       sync.Mutex
	taken    bool
	released bool
	shown    []led.Colour
}

func (f *fakeLight) Take() error { f.mu.Lock(); f.taken = true; f.mu.Unlock(); return nil }
func (f *fakeLight) Release() error {
	f.mu.Lock()
	f.released = true
	f.mu.Unlock()
	return nil
}
func (f *fakeLight) Show(c led.Colour) error {
	f.mu.Lock()
	f.shown = append(f.shown, c)
	f.mu.Unlock()
	return nil
}

func TestTheLEDBlinksAndIsGivenBack(t *testing.T) {
	light := &fakeLight{}
	r := &Runner{Log: slog.New(slog.DiscardHandler), LED: light}
	r.contact()
	r.active = &running{set: wire.StanceSet{Stance: wire.StanceConnect, Until: time.Now().Add(30 * time.Second)}}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.lightLED(ctx); close(done) }()
	time.Sleep(4 * fastBlink)
	cancel()
	<-done

	light.mu.Lock()
	defer light.mu.Unlock()
	if !light.taken || !light.released {
		t.Errorf("taken %v, released %v", light.taken, light.released)
	}
	var amber, off int
	for _, c := range light.shown {
		switch c {
		case led.Amber:
			amber++
		case led.Off:
			off++
		default:
			t.Errorf("showed %+v during a stance's last minute", c)
		}
	}
	// Four fast blinks: amber and dark each about four times, and each
	// change written once.
	if amber < 2 || off < 2 || len(light.shown) > 10 {
		t.Errorf("shown %d times: %d amber, %d dark", len(light.shown), amber, off)
	}
}
