//go:build linux

// The LED class is Linux's, and its names hold colons ("mmc0::",
// "sentinel:blue"), which Windows refuses in a file name: these tests fake
// /sys/class/leds, so they run where it exists.

package led_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jroedel/belfry/foundation/led"
)

// sysfs makes a folder of LEDs as /sys/class/leds lists them: each a
// folder with brightness and trigger.
func sysfs(t *testing.T, leds map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, trigger := range leds {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, name, "brightness"), []byte("1\n"), 0o644)
		os.WriteFile(filepath.Join(dir, name, "trigger"), []byte(trigger), 0o644)
	}
	return dir
}

func read(t *testing.T, dir, name, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name, file))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestABoardsOwnLEDs(t *testing.T) {
	dir := sysfs(t, map[string]string{"ACT": "none [mmc0] timer heartbeat", "PWR": "none timer [default-on]", "mmc0::": "[mmc0]"})
	l, ok := led.Find(dir, "sentinel")
	if !ok || l.Green != "ACT" || l.Red != "PWR" || l.Blue != "" {
		t.Fatalf("found %+v, %v", l, ok)
	}
	if l.CanShow(led.Blue) || !l.CanShow(led.Amber) {
		t.Error("a board's LEDs show amber and not blue")
	}

	if err := l.Take(); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "ACT", "trigger"); got != "none" {
		t.Errorf("ACT's trigger = %q after Take", got)
	}

	for _, c := range []struct {
		colour     led.Colour
		red, green string
	}{{led.Amber, "1", "1"}, {led.Red, "1", "0"}, {led.Green, "0", "1"}, {led.Blue, "0", "0"}, {led.Off, "0", "0"}} {
		if err := l.Show(c.colour); err != nil {
			t.Fatal(err)
		}
		if r, g := read(t, dir, "PWR", "brightness"), read(t, dir, "ACT", "brightness"); r != c.red || g != c.green {
			t.Errorf("%+v lit red %s, green %s", c.colour, r, g)
		}
	}

	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if a, p := read(t, dir, "ACT", "trigger"), read(t, dir, "PWR", "trigger"); a != "mmc0" || p != "default-on" {
		t.Errorf("released to %q and %q", a, p)
	}
}

func TestAnRGBLEDComesFirst(t *testing.T) {
	dir := sysfs(t, map[string]string{"led0": "[mmc0]", "led1": "[default-on]",
		"sentinel:red": "[none]", "sentinel:green": "[none]", "sentinel:blue": "[none]"})
	l, ok := led.Find(dir, "sentinel")
	if !ok || l.Blue != "sentinel:blue" {
		t.Fatalf("found %+v, %v", l, ok)
	}
	l.Take()
	if err := l.Show(led.Blue); err != nil {
		t.Fatal(err)
	}
	if read(t, dir, "sentinel:blue", "brightness") != "1" || read(t, dir, "sentinel:red", "brightness") != "0" {
		t.Error("blue isn't lit")
	}
}

func TestNoLEDs(t *testing.T) {
	if _, ok := led.Find(sysfs(t, map[string]string{"mmc0::": "[mmc0]"}), "sentinel"); ok {
		t.Error("found a light where there is none")
	}
	if _, ok := led.Find(filepath.Join(t.TempDir(), "missing"), "sentinel"); ok {
		t.Error("found a light in a folder that isn't there")
	}
}
