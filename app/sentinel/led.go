package sentinel

import (
	"context"
	"time"

	"github.com/jroedel/belfry/foundation/led"
)

// Light is a light the runner shows its state on (docs/04, "The LED"):
// *led.Light outside tests.
type Light interface {
	Take() error
	Show(led.Colour) error
	Release() error
}

// LEDPrefix is how an RGB LED's three are named for the sentinel:
// sentinel:red, sentinel:green and sentinel:blue (foundation/led).
const LEDPrefix = "sentinel"

// How the LED blinks: slow while a stance runs, fast in its last minute.
// A blink is the colour for half the period and dark for the other half.
const (
	slowBlink   = 2 * time.Second
	fastBlink   = 250 * time.Millisecond
	lastMinute  = time.Minute
	unreachable = 5 * time.Minute
)

// LEDState is what the LED shows at now: its colour and blink period, 0
// for steady.
//
//   - red, steady: belfry hasn't answered for over 5 minutes;
//   - amber, blinking slowly: an active stance runs; fast in its last
//     minute;
//   - green, steady: passive, and belfry answers.
//
// Blue, not enrolled, is never the runner's: it runs only once enrolled,
// and `sentinel enrol` shows blue meanwhile.
func (r *Runner) LEDState(now time.Time) (led.Colour, time.Duration) {
	if last := r.LastContact(); now.Sub(last) > unreachable {
		return led.Red, 0
	}
	r.stanceMu.Lock()
	active := r.active
	r.stanceMu.Unlock()
	switch {
	case active == nil:
		return led.Green, 0
	case active.set.Until.Sub(now) <= lastMinute:
		return led.Amber, fastBlink
	}
	return led.Amber, slowBlink
}

// lightLED shows LEDState on r.LED until ctx ends, then gives the LEDs
// back to the kernel. It checks eight times a second, as often as the
// fast blink changes, and writes only when what is lit changes.
func (r *Runner) lightLED(ctx context.Context) {
	if err := r.LED.Take(); err != nil {
		r.Log.Warn("the LED can't be set; check the udev rule sentinel install writes", "err", err)
		return
	}
	defer func() {
		if err := r.LED.Release(); err != nil {
			r.Log.Warn("the LED couldn't be given back to the system", "err", err)
		}
	}()

	tick := time.NewTicker(fastBlink / 2)
	defer tick.Stop()
	var (
		shown  led.Colour
		first  = true
		warned bool
	)
	for {
		now := time.Now()
		c, blink := r.LEDState(now)
		if blink > 0 && now.UnixNano()%int64(blink) >= int64(blink/2) {
			c = led.Off
		}
		if first || c != shown {
			if err := r.LED.Show(c); err != nil && !warned {
				r.Log.Warn("the LED can't be set", "err", err)
				warned = true
			}
			shown, first = c, false
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
