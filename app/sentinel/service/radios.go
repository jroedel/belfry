package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Stance radios (docs/04, "Connect"). A connect stance joins a network on
// a Wi-Fi radio through a wpa_supplicant of the sentinel's own, which runs
// as root, as wpa_supplicant must, and lets the group sentinel use its
// control socket: so the service joins networks with no root of its own,
// and nothing it sends becomes a command run as root. NetworkManager is
// told to leave those radios alone, or it would take them back.
//
// A stance radio is never the one the box reaches belfry over: install
// picks the Wi-Fi interfaces that don't carry its default route.

const (
	// WPAConf is the stance radios' wpa_supplicant configuration: no
	// network of its own, only the control socket.
	WPAConf = "/etc/sentinel/wpa_supplicant.conf"

	// UnitWPA is the unit template, one instance per radio.
	UnitWPA = "sentinel-wpa@.service"

	// nmConf tells NetworkManager to leave the radios alone, and nmDir is
	// where NetworkManager reads such files: only written where it exists.
	nmConf = "/etc/NetworkManager/conf.d/90-sentinel.conf"
	nmDir  = "/etc/NetworkManager/conf.d"

	// wantsDir is where systemctl enable links an instance, which is how
	// uninstall finds the instances to stop.
	wantsDir = "/etc/systemd/system/multi-user.target.wants"
)

const wpaConf = `# Written by sentinel install; sentinel uninstall removes it.
# The wpa_supplicant the sentinel joins networks with, for stances. It has
# no network of its own; the sentinel gives it one for each stance.
ctrl_interface=DIR=/run/sentinel-wpa GROUP=sentinel
update_config=0
`

const wpaUnit = `# Written by sentinel install; sentinel uninstall removes it.
[Unit]
Description=belfry sentinel: wpa_supplicant for stances on %i
Documentation=https://github.com/jroedel/belfry/blob/main/docs/04-the-sentinel.md
BindsTo=sys-subsystem-net-devices-%i.device
After=sys-subsystem-net-devices-%i.device
Before=sentinel.service

[Service]
ExecStart=/usr/sbin/wpa_supplicant -i %i -D nl80211 -c /etc/sentinel/wpa_supplicant.conf
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
`

func nmText(radios []string) string {
	devices := make([]string, len(radios))
	for i, r := range radios {
		devices[i] = "interface-name:" + r
	}
	return "# Written by sentinel install; sentinel uninstall removes it.\n" +
		"# The sentinel's stance radios: NetworkManager leaves them to the sentinel's own wpa_supplicant.\n" +
		"[keyfile]\nunmanaged-devices=" + strings.Join(devices, ";") + "\n"
}

// setUpRadios gives each stance radio its wpa_supplicant, and has
// NetworkManager leave it alone. Radios no longer wanted are stopped. It
// returns the radios.
func (h Host) setUpRadios(ctx context.Context) ([]string, error) {
	if h.StanceRadios == nil {
		return nil, nil
	}
	radios, err := h.StanceRadios()
	if err != nil {
		return nil, fmt.Errorf("finding the Wi-Fi radios for stances: %w", err)
	}
	slices.Sort(radios)

	before := h.wpaInstances()
	for _, r := range before {
		if !slices.Contains(radios, r) {
			if err := h.units().Ctl(ctx, "disable", "--now", wpaInstance(r)); err != nil {
				return nil, err
			}
		}
	}
	if len(radios) == 0 {
		return nil, h.removeRadioFiles(ctx)
	}

	if err := os.MkdirAll(filepath.Dir(h.path(WPAConf)), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(h.path(WPAConf), []byte(wpaConf), 0o600); err != nil {
		return nil, err
	}
	changed, err := h.units().Write(UnitWPA, []byte(wpaUnit))
	if err != nil {
		return nil, err
	}
	if changed {
		if err := h.units().Ctl(ctx, "daemon-reload"); err != nil {
			return nil, err
		}
	}

	// NetworkManager first, so it has let go of a radio before the
	// sentinel's wpa_supplicant takes it.
	if _, err := os.Stat(h.path(nmDir)); err == nil {
		text := nmText(radios)
		if old, _ := os.ReadFile(h.path(nmConf)); string(old) != text {
			if err := os.WriteFile(h.path(nmConf), []byte(text), 0o644); err != nil {
				return nil, err
			}
			if err := h.units().Ctl(ctx, "try-reload-or-restart", "NetworkManager.service"); err != nil {
				return nil, err
			}
		}
	}

	for _, r := range radios {
		if err := h.units().Ctl(ctx, "enable", "--now", wpaInstance(r)); err != nil {
			return nil, err
		}
	}
	return radios, nil
}

// removeRadios undoes setUpRadios, carrying on past what fails.
func (h Host) removeRadios(ctx context.Context) error {
	var errs []error
	for _, r := range h.wpaInstances() {
		errs = append(errs, h.units().Ctl(ctx, "disable", "--now", wpaInstance(r)))
	}
	errs = append(errs, h.removeRadioFiles(ctx))
	return errors.Join(errs...)
}

func (h Host) removeRadioFiles(ctx context.Context) error {
	var errs []error
	if h.units().Exists(UnitWPA) {
		errs = append(errs, h.units().Remove(UnitWPA), h.units().Ctl(ctx, "daemon-reload"))
	}
	errs = append(errs, os.RemoveAll(filepath.Dir(h.path(WPAConf))))
	if _, err := os.Stat(h.path(nmConf)); err == nil {
		errs = append(errs, os.Remove(h.path(nmConf)), h.units().Ctl(ctx, "try-reload-or-restart", "NetworkManager.service"))
	}
	return errors.Join(errs...)
}

// wpaInstances are the radios whose wpa_supplicant is enabled.
func (h Host) wpaInstances() []string {
	entries, err := os.ReadDir(h.path(wantsDir))
	if errors.Is(err, fs.ErrNotExist) || err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if r, ok := strings.CutPrefix(e.Name(), "sentinel-wpa@"); ok {
			out = append(out, strings.TrimSuffix(r, ".service"))
		}
	}
	return out
}

func wpaInstance(radio string) string { return "sentinel-wpa@" + radio + ".service" }

// StanceRadioNames are the radios set up for stances, for a person to read.
func (h Host) StanceRadioNames() []string { return h.wpaInstances() }
