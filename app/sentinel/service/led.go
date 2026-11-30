package service

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/jroedel/belfry/foundation/led"
)

// The LED (docs/04, "The LED"). Its files in /sys belong to root, and the
// service runs as sentinel, so install has the group sentinel write the
// two it uses on each LED it may show its state on: brightness, and
// trigger, to take the LED from the kernel and give it back. A udev rule
// does it at every boot, as the LEDs appear; install does it at once for
// those already there. Nothing else in /sys is touched.
//
// The LEDs are a Raspberry Pi's own (ACT and PWR on a Pi 5, led0 and led1
// before it) and an RGB LED a person adds, named sentinel:red,
// sentinel:green and sentinel:blue by a gpio-leds overlay.

const (
	// LEDRules is the udev rule. It is written only where udev reads
	// rules from, so a machine without udev is left alone.
	LEDRules = "/etc/udev/rules.d/90-sentinel-led.rules"
	udevDir  = "/etc/udev/rules.d"
)

const ledRules = `# Written by sentinel install; sentinel uninstall removes it.
# Lets the group sentinel set the LED the sentinel shows its state on
# (docs/04, "The LED"): a Raspberry Pi's own, or an RGB LED named
# sentinel:red, sentinel:green and sentinel:blue.
SUBSYSTEM=="leds", KERNEL=="ACT|PWR|led0|led1|sentinel:*", ACTION=="add", RUN+="/bin/chgrp sentinel /sys%p/brightness /sys%p/trigger", RUN+="/bin/chmod g+w /sys%p/brightness /sys%p/trigger"
`

// ledNames are the LEDs in Root's /sys/class/leds the rule matches.
func (h Host) ledNames() []string {
	entries, err := os.ReadDir(h.path(led.Dir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		switch {
		case n == "ACT", n == "PWR", n == "led0", n == "led1", strings.HasPrefix(n, "sentinel:"):
			out = append(out, n)
		}
	}
	return out
}

// setUpLED writes the udev rule and gives the group gid the LEDs already
// there.
func (h Host) setUpLED(ctx context.Context, gid int) error {
	if _, err := os.Stat(h.path(udevDir)); err != nil {
		return nil
	}
	if old, _ := os.ReadFile(h.path(LEDRules)); string(old) != ledRules {
		if err := os.WriteFile(h.path(LEDRules), []byte(ledRules), 0o644); err != nil {
			return err
		}
		if err := h.Run.Run(ctx, "udevadm", "control", "--reload"); err != nil {
			return err
		}
	}
	return h.ownLEDs(gid, 0o664)
}

// removeLED undoes setUpLED, giving the LEDs' files back to root.
func (h Host) removeLED(ctx context.Context) error {
	if _, err := os.Stat(h.path(LEDRules)); err != nil {
		return nil
	}
	return errors.Join(os.Remove(h.path(LEDRules)), h.Run.Run(ctx, "udevadm", "control", "--reload"), h.ownLEDs(0, 0o644))
}

// ownLEDs gives each LED's files to group gid, with mode. The owner stays
// root: -1 leaves it as it is.
func (h Host) ownLEDs(gid int, mode os.FileMode) error {
	var errs []error
	for _, n := range h.ledNames() {
		for _, f := range led.Files(h.path(led.Dir), n) {
			if _, err := os.Stat(f); err != nil {
				continue
			}
			errs = append(errs, h.Chown(f, -1, gid), os.Chmod(f, mode))
		}
	}
	return errors.Join(errs...)
}
