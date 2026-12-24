// Package service installs the sentinel as a service that starts at every
// boot, removes it again, and is the root helper that does both on the
// service's behalf (docs/11, "Installing a sentinel").
//
// A sentinel is meant to be run once by a person and never touched again:
// `sudo ./sentinel enrol --hub … CODE` enrols it, copies it to
// /opt/sentinel, makes it a user of its own, and starts it under systemd.
// From then on it is systemd's to keep running, and the console's to
// remove.
//
// The service never runs as root (docs/04). It runs as the user sentinel
// with the two capabilities its probes need. The few things that do need
// root after installation (removing itself, stopping itself for good, and,
// with milestone 4, replacing its own binary) are asked of a root helper:
// the service drops an empty file named for the request in its requests
// folder, a systemd .path unit starts the helper, and the helper does that
// one fixed thing. The helper reads names, never contents, so nothing the
// service writes, and nothing belfry tells the service, becomes an argument
// to a command run as root.
//
// Linux only for now: Windows' service (docs/13) arrives with its own pull
// request, and until then Default says so instead of pretending.
package service

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jroedel/belfry/foundation/install"
	"github.com/jroedel/belfry/foundation/oscmd"
	"github.com/jroedel/belfry/foundation/systemd"
)

// Where an installed sentinel lives. The units name these paths as they
// are; Host.Root only moves where this package reads and writes, for tests.
const (
	BinDir   = "/opt/sentinel"
	Bin      = BinDir + "/sentinel"
	StateDir = "/var/lib/sentinel"
	User     = "sentinel"

	// RequestsDir is where the service asks its helper for things.
	RequestsDir = StateDir + "/requests"

	// identityFile is app/sentinel's identity file, which says the sentinel
	// is enrolled: the service is started only once it exists.
	identityFile = "identity.json"
)

// The units, by name.
const (
	UnitService = "sentinel.service"
	UnitPath    = "sentinel-helper.path"
	UnitHelper  = "sentinel-helper.service"
)

// ExitStopped is the exit status with which the service says it has asked
// its helper to stop or remove it, and must not be restarted meanwhile.
const ExitStopped = 3

// ErrUnsupported means this operating system has no service to install yet.
var ErrUnsupported = errors.New("installing the sentinel as a service is built for Linux only so far; run it by hand with --no-install")

// Host is the machine the sentinel is installed on: where its files go and
// how its commands are run. Default is the real one; tests give a folder
// and a recorder.
type Host struct {
	// Root is put in front of every path this package reads or writes; ""
	// on a real machine.
	Root string

	Run oscmd.Runner

	// LookupUser finds a user's ids; found is false when there is no such
	// user.
	LookupUser func(name string) (uid, gid int, found bool, err error)

	// Chown changes a file's owner without following a symbolic link.
	Chown func(path string, uid, gid int) error

	// What the helper installs updates with (update.go): this build's
	// version and the release key compiled into it. An empty Key refuses
	// every update.
	Version string
	Key     ed25519.PublicKey

	// Smoke runs a binary and returns what it printed; selfupdate.Run
	// when nil.
	Smoke func(ctx context.Context, path string, args ...string) (string, error)

	// Now is the clock; time.Now when nil.
	Now func() time.Time

	// CtrlGroup is the group that may use the system's own wpa_supplicant
	// control sockets (netdev on Raspberry Pi OS), and whether there is
	// one other than root: the group of the folder they are in, which the
	// supplicant gives its ctrl_interface GROUP. Nil finds none.
	CtrlGroup func() (string, bool)

	// StanceRadios finds the Wi-Fi radios to set up for stances
	// (radios.go): those that don't carry the default route. Nil sets up
	// none.
	StanceRadios func() ([]string, error)
}

func (h Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h Host) units() systemd.Units {
	return systemd.Units{Dir: h.path(systemd.Dir), Run: h.Run}
}

// Enrolled reports whether the installed sentinel has an identity.
func (h Host) Enrolled() bool {
	_, err := os.Stat(filepath.Join(h.path(StateDir), identityFile))
	return err == nil
}

// Installed reports whether the sentinel's service is installed.
func (h Host) Installed() bool { return h.units().Exists(UnitService) }

// Install installs the program at self as the sentinel's service, or
// brings an installed one up to date: the binary, its user, its state
// folder and the units. It starts (or restarts) the service when the
// sentinel is enrolled, and reports whether it did. Run twice, it changes
// nothing the second time but the restart.
func (h Host) Install(ctx context.Context, self string) (started bool, err error) {
	h.endProbation(ctx)

	if err := h.copyBinary(self); err != nil {
		return false, err
	}

	uid, gid, err := h.ensureUser(ctx)
	if err != nil {
		return false, err
	}

	if err := h.ownState(uid, gid); err != nil {
		return false, err
	}

	u := h.units()
	if _, err := h.writeUnits(ctx); err != nil {
		return false, err
	}

	if err := u.Ctl(ctx, "enable", "--now", UnitPath); err != nil {
		return false, err
	}
	if _, err := h.setUpRadios(ctx); err != nil {
		return false, err
	}
	if err := h.setUpLED(ctx, gid); err != nil {
		return false, fmt.Errorf("letting the sentinel set its LED: %w", err)
	}
	if err := u.Ctl(ctx, "enable", UnitService); err != nil {
		return false, err
	}

	if !h.Enrolled() {
		return false, nil
	}
	if err := u.Ctl(ctx, "restart", UnitService); err != nil {
		return false, err
	}
	return true, nil
}

// writeUnits writes the three units as this binary has them, reloads
// systemd if any changed, and reports whether the service's own did.
func (h Host) writeUnits(ctx context.Context) (serviceChanged bool, err error) {
	u := h.units()
	changed := false
	for _, unit := range []struct{ name, text string }{
		{UnitService, h.serviceUnit()}, {UnitPath, pathUnit}, {UnitHelper, helperUnit},
	} {
		c, err := u.Write(unit.name, []byte(unit.text))
		if err != nil {
			return false, fmt.Errorf("writing the unit %s: %w", unit.name, err)
		}
		changed = changed || c
		serviceChanged = serviceChanged || (c && unit.name == UnitService)
	}
	if !changed {
		return false, nil
	}
	return serviceChanged, u.Ctl(ctx, "daemon-reload")
}

// RefreshUnits is RequestRefresh: it brings the units up to what this
// binary writes, and restarts the service if its own unit changed. It
// reports whether it did.
//
// An update replaces the binary and nothing else, so a unit that a later
// version writes differently (#85 added the supplicant's group) would
// otherwise wait for a person to run install again. The helper runs as the
// installed binary, which after an update is the new one, so it knows the
// new units.
//
// It does nothing while an update is on probation. The rollback is run by
// the old binary and puts back the binary alone: a unit the new version
// wrote, kept through a rollback, could stop the old one from starting,
// and nobody would come to fix it. Once the new version is kept, its units
// are as safe as it is.
func (h Host) RefreshUnits(ctx context.Context) (bool, error) {
	if OnProbation(h.Root) {
		return false, fmt.Errorf("the units are left as they are: %w", ErrOnProbation)
	}
	changed, err := h.writeUnits(ctx)
	if err != nil || !changed {
		return false, err
	}
	return true, h.units().Ctl(ctx, "restart", UnitService)
}

// OSCtrlDirs are where a system's own wpa_supplicant keeps its control
// sockets: ctrl_interface=DIR=/var/run/wpa_supplicant on Raspberry Pi OS
// and Debian, /run/wpa_supplicant where /var/run isn't its link. The
// sentinel's join reader looks there, and install gives the service the
// group of the first there is.
var OSCtrlDirs = []string{"/run/wpa_supplicant", "/var/run/wpa_supplicant"}

// serviceUnit is the service's unit, with the control sockets' group among
// its supplementary groups where the system's wpa_supplicant has one.
//
// The link radio's join phases (docs/04, R1) exist only on that socket on a
// Raspberry Pi whose dhcpcd starts wpa_supplicant: it starts it without
// -s, so not one line reaches syslog or the journal, even at debug level
// (#78's follow-up, from site A). The socket also lets whoever opens it
// reconfigure the supplicant, which is why this was first left to a person;
// without it, the sentinel can't say why a link dropped or changed band,
// which is the first thing it is for. The group is given in the unit rather
// than to the user, so it goes with the unit on uninstall, and nothing else
// running as sentinel has it.
func (h Host) serviceUnit() string {
	if h.CtrlGroup == nil {
		return serviceUnit
	}
	group, ok := h.CtrlGroup()
	if !ok || !groupName.MatchString(group) {
		return serviceUnit
	}
	return strings.Replace(serviceUnit, "SupplementaryGroups=systemd-journal\n",
		"SupplementaryGroups=systemd-journal "+group+"\n", 1)
}

// groupName is a group name safe to write into a unit: what useradd
// accepts, so nothing read from the system can add a line of its own.
var groupName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// copyBinary puts self at Bin, unless self already is it: running the
// installed copy's install only refreshes the units.
func (h Host) copyBinary(self string) error {
	target := h.path(Bin)
	if a, err := os.Stat(self); err == nil {
		if b, err := os.Stat(target); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	_, err := install.Copy(self, h.path(BinDir), filepath.Base(Bin))
	return err
}

// ensureUser makes the sentinel's system user, with a group of its own, if
// it isn't there yet.
func (h Host) ensureUser(ctx context.Context) (uid, gid int, err error) {
	uid, gid, found, err := h.LookupUser(User)
	switch {
	case err != nil:
		return 0, 0, err
	case found:
		return uid, gid, nil
	}

	if err := h.Run.Run(ctx, "useradd", "--system", "--user-group", "--no-create-home",
		"--home-dir", StateDir, "--shell", "/usr/sbin/nologin", "--comment", "belfry sentinel", User); err != nil {
		return 0, 0, fmt.Errorf("making the user %s: %w", User, err)
	}

	uid, gid, found, err = h.LookupUser(User)
	switch {
	case err != nil:
		return 0, 0, err
	case !found:
		return 0, 0, fmt.Errorf("useradd made no user %s", User)
	}
	return uid, gid, nil
}

// ownState makes the state and requests folders, readable by the sentinel
// alone, and gives the sentinel everything in them: an identity enrolled as
// root a moment ago, or one from a sentinel run by hand before.
func (h Host) ownState(uid, gid int) error {
	state := h.path(StateDir)
	if err := os.MkdirAll(h.path(RequestsDir), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(state, 0o700); err != nil {
		return err
	}
	return filepath.WalkDir(state, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return h.Chown(p, uid, gid)
	})
}

// Uninstall removes the sentinel from the machine: the service and the
// helper, the binary, the state folder with its identity, and its user. It
// carries on past a step that fails, so as much as possible is gone, and
// reports what failed. found is false when there was nothing to remove.
func (h Host) Uninstall(ctx context.Context) (found bool, err error) {
	u := h.units()
	var errs []error

	present := []string{}
	for _, name := range []string{UnitService, UnitPath, UnitHelper} {
		if u.Exists(name) {
			present = append(present, name)
		}
	}

	// Stop the service and the path unit, never the helper: Uninstall may
	// be running inside it, and stopping it would stop this.
	for _, name := range []string{UnitService, UnitPath} {
		if u.Exists(name) {
			errs = append(errs, u.Ctl(ctx, "disable", "--now", name))
		}
	}
	if _, err := os.Stat(h.path(HelperDir)); err == nil {
		_ = u.Ctl(ctx, "stop", rollbackUnit+".timer")
	}
	errs = append(errs, h.removeRadios(ctx), h.removeLED(ctx))
	errs = append(errs, u.Remove(UnitService, UnitPath, UnitHelper))
	if len(present) > 0 {
		errs = append(errs, u.Ctl(ctx, "daemon-reload"))
	}

	for _, dir := range []string{BinDir, StateDir, HelperDir} {
		if _, err := os.Lstat(h.path(dir)); err == nil {
			found = true
		}
		errs = append(errs, os.RemoveAll(h.path(dir)))
	}

	_, _, userFound, err := h.LookupUser(User)
	errs = append(errs, err)
	if userFound {
		errs = append(errs, h.Run.Run(ctx, "userdel", User))
	}

	return found || userFound || len(present) > 0, errors.Join(errs...)
}

// Disable stops the service and keeps it from starting at boot. Its files
// stay, so `sentinel enrol` with a new code, or `sentinel uninstall`, is
// all a person needs afterwards.
func (h Host) Disable(ctx context.Context) error {
	return h.units().Ctl(ctx, "disable", "--now", UnitService)
}

// Handle is the root helper: it takes every request waiting in the
// requests folder and does it. Each request's file is removed before it is
// done, so a request that fails isn't tried again and again by the path
// unit; the service asks again if it still wants it. A name the helper
// doesn't know is removed and reported, never acted on.
func (h Host) Handle(ctx context.Context) (done []Request, unknown []string, err error) {
	dir := h.path(RequestsDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}

	asked := map[Request]bool{}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
		r, err := ParseRequest(e.Name())
		if err != nil {
			unknown = append(unknown, e.Name())
			continue
		}
		asked[r] = true
	}

	switch {
	case asked[RequestUninstall]:
		// Removing the sentinel also stops it; a disable or an update asked
		// alongside has nothing left to do.
		_, err := h.Uninstall(ctx)
		return []Request{RequestUninstall}, unknown, err
	case asked[RequestDisable]:
		return []Request{RequestDisable}, unknown, h.Disable(ctx)
	case asked[RequestUpdate]:
		// A refresh asked alongside waits for the service's next run, which
		// asks again once the update is kept.
		_, err := h.Update(ctx)
		return []Request{RequestUpdate}, unknown, err
	case asked[RequestRefresh]:
		_, err := h.RefreshUnits(ctx)
		return []Request{RequestRefresh}, unknown, err
	}
	return nil, unknown, nil
}

// Ask asks the helper for r, from a sentinel whose state folder is
// stateDir. A sentinel run by hand has no helper; its request is written
// all the same, and nothing acts on it.
func Ask(stateDir string, r Request) error {
	dir := filepath.Join(stateDir, filepath.Base(RequestsDir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, r.String()), nil, 0o600)
}
