// Package led lights a board's LEDs through Linux's LED class
// (/sys/class/leds), so someone standing by the box can tell what it is
// doing.
//
// It drives one of two kinds of light, whichever Find finds first:
//
//   - an RGB LED, three LEDs named <prefix>:red, <prefix>:green and
//     <prefix>:blue, as a gpio-leds device tree overlay names them for a
//     small LED on a Raspberry Pi's GPIO header;
//   - a Raspberry Pi's own two, the green activity LED and the red power
//     LED (ACT and PWR on a Pi 5, led0 and led1 on older ones), which make
//     green, red, and amber with both lit, but no blue.
//
// Taking an LED sets its kernel trigger to none, so the kernel stops
// blinking it for the SD card or showing power on it; Release gives each
// back the trigger it had. Writing them needs the files to be writable by
// the program's user, which an installer arranges with a udev rule.
//
// This is a foundation leaf: it knows LEDs, not sentinels.
package led

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Dir is where Linux lists the LEDs.
const Dir = "/sys/class/leds"

// Colour is which of red, green and blue are lit. Amber is red and green.
type Colour struct{ R, G, B bool }

// The colours a light shows.
var (
	Off   = Colour{}
	Green = Colour{G: true}
	Amber = Colour{R: true, G: true}
	Red   = Colour{R: true}
	Blue  = Colour{B: true}
)

// Board names the Raspberry Pi's own LEDs, green then red, newest naming
// first.
var Board = [][2]string{{"ACT", "PWR"}, {"led0", "led1"}}

// Light is a set of LEDs that shows a colour. Its zero value has none.
type Light struct {
	// Dir is where the LEDs are, Dir unless a test says otherwise.
	Dir string
	// Red, Green and Blue are the LEDs' names in Dir; "" where it has
	// none, as a board has no blue.
	Red, Green, Blue string

	triggers map[string]string
}

// Find looks in dir for an RGB LED named prefix:red, prefix:green and
// prefix:blue, then for a Raspberry Pi's own, and reports false when
// there is neither.
func Find(dir, prefix string) (*Light, bool) {
	has := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name, "brightness"))
		return err == nil
	}
	if r, g, b := prefix+":red", prefix+":green", prefix+":blue"; has(r) && has(g) && has(b) {
		return &Light{Dir: dir, Red: r, Green: g, Blue: b}, true
	}
	for _, pair := range Board {
		if has(pair[0]) && has(pair[1]) {
			return &Light{Dir: dir, Green: pair[0], Red: pair[1]}, true
		}
	}
	return nil, false
}

// CanShow reports whether the light can show c: a board has no blue.
func (l *Light) CanShow(c Colour) bool {
	return (!c.R || l.Red != "") && (!c.G || l.Green != "") && (!c.B || l.Blue != "")
}

func (l *Light) names() []string {
	var out []string
	for _, n := range []string{l.Red, l.Green, l.Blue} {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// Take stops the kernel's own use of the LEDs, remembering the trigger
// each had for Release.
func (l *Light) Take() error {
	l.triggers = map[string]string{}
	for _, n := range l.names() {
		b, err := os.ReadFile(filepath.Join(l.Dir, n, "trigger"))
		if err != nil {
			return fmt.Errorf("reading %s's trigger: %w", n, err)
		}
		l.triggers[n] = current(string(b))
		if err := l.write(n, "trigger", "none"); err != nil {
			return err
		}
	}
	return nil
}

// current is the trigger in use, from the trigger file's list, where it
// is the one in brackets: "none [mmc0] timer".
func current(list string) string {
	for f := range strings.FieldsSeq(list) {
		if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			return strings.Trim(f, "[]")
		}
	}
	return "none"
}

// Show lights c. A colour the light can't show leaves it off.
func (l *Light) Show(c Colour) error {
	if !l.CanShow(c) {
		c = Off
	}
	var errs []error
	for _, s := range []struct {
		name string
		on   bool
	}{{l.Red, c.R}, {l.Green, c.G}, {l.Blue, c.B}} {
		if s.name == "" {
			continue
		}
		v := "0"
		if s.on {
			v = "1"
		}
		errs = append(errs, l.write(s.name, "brightness", v))
	}
	return errors.Join(errs...)
}

// Release gives each LED back the trigger it had before Take, which turns
// a Pi's own back into its activity and power lights.
func (l *Light) Release() error {
	var errs []error
	for _, n := range l.names() {
		t, ok := l.triggers[n]
		if !ok {
			continue
		}
		errs = append(errs, l.write(n, "brightness", "0"), l.write(n, "trigger", t))
	}
	l.triggers = nil
	return errors.Join(errs...)
}

// write sets one of an LED's files. It never creates one: an LED that has
// gone is an error, not a new file.
func (l *Light) write(name, file, value string) error {
	f, err := os.OpenFile(filepath.Join(l.Dir, name, file), os.O_WRONLY|os.O_TRUNC, 0)
	if err == nil {
		_, err = f.WriteString(value)
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		return fmt.Errorf("setting %s's %s: %w", name, file, err)
	}
	return nil
}

// Files are the files a program writes to drive the LED called name, for
// an installer to make writable.
func Files(dir, name string) []string {
	return []string{filepath.Join(dir, name, "brightness"), filepath.Join(dir, name, "trigger")}
}
