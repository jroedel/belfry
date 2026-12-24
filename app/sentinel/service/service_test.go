// Linux only: what these install is systemd's, and the modes they check
// are Unix ones.

//go:build linux

package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/foundation/oscmd"
)

// fakeHost is a Host in a temporary folder: commands are recorded, the
// user sentinel exists once useradd has run (or from the start), and
// chown records instead of changing anything.
type fakeHost struct {
	service.Host
	rec     *oscmd.Recorder
	user    bool
	chowned []string
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	f := &fakeHost{rec: &oscmd.Recorder{}}
	f.Host = service.Host{
		Root: t.TempDir(),
		Run:  runFunc(f.run),
		LookupUser: func(name string) (int, int, bool, error) {
			if name != service.User {
				t.Errorf("looked up user %q", name)
			}
			return 990, 990, f.user, nil
		},
		Chown: func(p string, uid, gid int) error {
			rel, _ := filepath.Rel(f.Root, p)
			rel = "/" + filepath.ToSlash(rel)
			switch {
			case uid == 990 && gid == 990:
				f.chowned = append(f.chowned, rel)
			case uid == -1 && strings.HasPrefix(rel, "/sys/class/leds/"):
				// An LED's file: its group only, root's or sentinel's.
				f.chowned = append(f.chowned, rel+" :"+strconv.Itoa(gid))
			default:
				t.Errorf("chown %s to %d:%d", p, uid, gid)
			}
			return nil
		},
	}
	return f
}

func (f *fakeHost) run(ctx context.Context, name string, args ...string) error {
	switch name {
	case "useradd":
		f.user = true
	case "userdel":
		f.user = false
	}
	return f.rec.Run(ctx, name, args...)
}

type runFunc func(ctx context.Context, name string, args ...string) error

func (r runFunc) Run(ctx context.Context, name string, args ...string) error {
	return r(ctx, name, args...)
}

func (f *fakeHost) file(p string) string { return filepath.Join(f.Root, p) }

func program(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sentinel-linux-arm64")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func enrol(t *testing.T, f *fakeHost) {
	t.Helper()
	if err := os.MkdirAll(f.file(service.StateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.file(service.StateDir), "identity.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A fresh machine, enrolled a moment ago as root: everything is made, in
// an order where nothing starts before it can run, and the service starts.
func TestInstallOnAFreshMachineStartsAnEnrolledSentinel(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)

	started, err := f.Install(t.Context(), program(t, "v1"))
	if err != nil {
		t.Fatal(err)
	}
	if !started {
		t.Error("an enrolled sentinel was not started")
	}

	want := []string{
		"useradd --system --user-group --no-create-home --home-dir /var/lib/sentinel --shell /usr/sbin/nologin --comment belfry sentinel sentinel",
		"systemctl daemon-reload",
		"systemctl enable --now sentinel-helper.path",
		"systemctl enable sentinel.service",
		"systemctl restart sentinel.service",
	}
	if got := f.rec.Calls(); !slices.Equal(got, want) {
		t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if b, _ := os.ReadFile(f.file(service.Bin)); string(b) != "v1" {
		t.Errorf("installed binary %q", b)
	}
	if info, _ := os.Stat(f.file(service.Bin)); info.Mode().Perm() != 0o755 {
		t.Errorf("binary mode %v", info.Mode())
	}
	if info, _ := os.Stat(f.file(service.StateDir)); info.Mode().Perm() != 0o700 {
		t.Errorf("state folder mode %v", info.Mode())
	}

	// The identity root wrote is the sentinel's now, and so is the folder it
	// will ask its helper through.
	for _, p := range []string{service.StateDir, service.StateDir + "/identity.json", service.RequestsDir} {
		if !slices.Contains(f.chowned, p) {
			t.Errorf("%s was not given to the sentinel; chowned %v", p, f.chowned)
		}
	}

	unit, _ := os.ReadFile(f.file("/etc/systemd/system/sentinel.service"))
	for _, line := range []string{
		"User=sentinel", "ExecStart=/opt/sentinel/sentinel run", "Restart=always",
		"AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW", "ConditionPathExists=/var/lib/sentinel/identity.json",
		"RestartPreventExitStatus=3", "WantedBy=multi-user.target", "SupplementaryGroups=systemd-journal",
	} {
		if !strings.Contains(string(unit), "\n"+line+"\n") {
			t.Errorf("sentinel.service lacks %q", line)
		}
	}
	if !strings.Contains(string(unit), "\nRestartPreventExitStatus="+strconv.Itoa(service.ExitStopped)+"\n") {
		t.Error("the unit and ExitStopped disagree")
	}
	path, _ := os.ReadFile(f.file("/etc/systemd/system/sentinel-helper.path"))
	if !strings.Contains(string(path), "\nDirectoryNotEmpty="+service.RequestsDir+"\n") {
		t.Errorf("sentinel-helper.path watches something else:\n%s", path)
	}
	helper, _ := os.ReadFile(f.file("/etc/systemd/system/sentinel-helper.service"))
	if !strings.Contains(string(helper), "\nExecStart=/opt/sentinel/sentinel helper\n") {
		t.Errorf("sentinel-helper.service runs something else:\n%s", helper)
	}
}

// Installed without a code yet, it waits: enabled for boot, not started.
func TestInstallBeforeEnrolmentDoesNotStart(t *testing.T) {
	f := newFakeHost(t)

	started, err := f.Install(t.Context(), program(t, "v1"))
	if err != nil {
		t.Fatal(err)
	}
	if started || slices.Contains(f.rec.Calls(), "systemctl restart sentinel.service") {
		t.Error("a sentinel with no identity was started")
	}
	if f.Enrolled() || !f.Installed() {
		t.Errorf("enrolled %v, installed %v", f.Enrolled(), f.Installed())
	}
}

// Installing again, with a newer binary, replaces it and restarts the
// service, and makes no user and reloads nothing that didn't change.
func TestInstallAgainReplacesTheBinaryAndRestarts(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	before := len(f.rec.Calls())

	if _, err := f.Install(t.Context(), program(t, "v2")); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"systemctl enable --now sentinel-helper.path",
		"systemctl enable sentinel.service",
		"systemctl restart sentinel.service",
	}
	if got := f.rec.Calls()[before:]; !slices.Equal(got, want) {
		t.Errorf("the second install ran:\n%s", strings.Join(got, "\n"))
	}
	if b, _ := os.ReadFile(f.file(service.Bin)); string(b) != "v2" {
		t.Errorf("installed binary %q after the second install", b)
	}
	if entries, _ := os.ReadDir(f.file(service.BinDir)); len(entries) != 1 {
		t.Errorf("left beside the binary: %v", entries)
	}
}

// The installed copy running its own install keeps itself, and refreshes
// the rest.
func TestInstallFromTheInstalledCopy(t *testing.T) {
	f := newFakeHost(t)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Install(t.Context(), f.file(service.Bin)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(f.file(service.Bin)); string(b) != "v1" {
		t.Errorf("installed binary %q", b)
	}
}

func TestInstallStopsAtAFailure(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)
	f.rec.Fail = map[string]error{"systemctl enable --now sentinel-helper.path": errors.New("no systemd")}

	if _, err := f.Install(t.Context(), program(t, "v1")); err == nil || !strings.Contains(err.Error(), "no systemd") {
		t.Errorf("install = %v, want systemd's refusal", err)
	}
	if slices.Contains(f.rec.Calls(), "systemctl restart sentinel.service") {
		t.Error("the service was started after a step failed")
	}
}

func TestUninstallRemovesEverything(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	before := len(f.rec.Calls())

	found, err := f.Uninstall(t.Context())
	if err != nil || !found {
		t.Fatalf("uninstall = %v, %v", found, err)
	}

	want := []string{
		"systemctl disable --now sentinel.service",
		"systemctl disable --now sentinel-helper.path",
		"systemctl daemon-reload",
		"userdel sentinel",
	}
	if got := f.rec.Calls()[before:]; !slices.Equal(got, want) {
		t.Errorf("uninstall ran:\n%s", strings.Join(got, "\n"))
	}
	for _, p := range []string{service.BinDir, service.StateDir, "/etc/systemd/system/sentinel.service",
		"/etc/systemd/system/sentinel-helper.path", "/etc/systemd/system/sentinel-helper.service"} {
		if _, err := os.Lstat(f.file(p)); err == nil {
			t.Errorf("%s is still there", p)
		}
	}

	// And again: nothing to do, and nothing run.
	before = len(f.rec.Calls())
	found, err = f.Uninstall(t.Context())
	if err != nil || found {
		t.Errorf("second uninstall = %v, %v", found, err)
	}
	if got := f.rec.Calls()[before:]; len(got) != 0 {
		t.Errorf("second uninstall ran %v", got)
	}
}

// One failed step doesn't leave the rest behind.
func TestUninstallCarriesOnPastAFailure(t *testing.T) {
	f := newFakeHost(t)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	f.rec.Fail = map[string]error{"systemctl disable --now sentinel.service": errors.New("busy")}

	if _, err := f.Uninstall(t.Context()); err == nil {
		t.Error("the failure was not reported")
	}
	if _, err := os.Lstat(f.file(service.Bin)); err == nil || f.user {
		t.Error("a failure early on stopped the rest")
	}
}

func TestTheHelperDoesWhatItIsAsked(t *testing.T) {
	f := newFakeHost(t)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}

	if err := service.Ask(f.file(service.StateDir), service.RequestDisable); err != nil {
		t.Fatal(err)
	}
	before := len(f.rec.Calls())
	done, unknown, err := f.Handle(t.Context())
	if err != nil || !slices.Equal(done, []service.Request{service.RequestDisable}) || len(unknown) != 0 {
		t.Fatalf("handle = %v, %v, %v", done, unknown, err)
	}
	if got := f.rec.Calls()[before:]; !slices.Equal(got, []string{"systemctl disable --now sentinel.service"}) {
		t.Errorf("disable ran %v", got)
	}
	if entries, _ := os.ReadDir(f.file(service.RequestsDir)); len(entries) != 0 {
		t.Errorf("requests left behind: %v", entries)
	}

	// Nothing waiting: nothing done.
	before = len(f.rec.Calls())
	if done, _, err := f.Handle(t.Context()); err != nil || len(done) != 0 || len(f.rec.Calls()) != before {
		t.Errorf("an empty folder did %v, %v", done, err)
	}

	// Uninstall wins over a disable asked alongside.
	service.Ask(f.file(service.StateDir), service.RequestDisable)
	service.Ask(f.file(service.StateDir), service.RequestUninstall)
	done, _, err = f.Handle(t.Context())
	if err != nil || !slices.Equal(done, []service.Request{service.RequestUninstall}) {
		t.Fatalf("handle = %v, %v", done, err)
	}
	if f.Installed() || f.user {
		t.Error("the helper's uninstall left the sentinel installed")
	}
}

// A name the helper doesn't know is removed, reported, and nothing is run;
// in particular, a file's contents are never read.
func TestTheHelperIgnoresWhatItDoesNotKnow(t *testing.T) {
	f := newFakeHost(t)
	dir := f.file(service.RequestsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "rm -rf"), []byte("uninstall"), 0o600)
	os.WriteFile(filepath.Join(dir, "reboot"), nil, 0o600)

	done, unknown, err := f.Handle(t.Context())
	if err != nil || len(done) != 0 {
		t.Fatalf("handle = %v, %v", done, err)
	}
	slices.Sort(unknown)
	if !slices.Equal(unknown, []string{"reboot", "rm -rf"}) {
		t.Errorf("unknown = %q", unknown)
	}
	if got := f.rec.Calls(); len(got) != 0 {
		t.Errorf("ran %v", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("left %v", entries)
	}
}

// A machine with a spare Wi-Fi radio gets a wpa_supplicant for it, and
// NetworkManager is told to leave it; uninstalling takes both away.
func TestInstallSetsUpStanceRadios(t *testing.T) {
	f := newFakeHost(t)
	f.StanceRadios = func() ([]string, error) { return []string{"wlan0"}, nil }
	if err := os.MkdirAll(f.file("/etc/NetworkManager/conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	calls := f.rec.Calls()
	nm, wpa := slices.Index(calls, "systemctl try-reload-or-restart NetworkManager.service"), slices.Index(calls, "systemctl enable --now sentinel-wpa@wlan0.service")
	if nm < 0 || wpa < 0 || nm > wpa {
		t.Errorf("commands:\n%s\nwant NetworkManager reloaded, then the radio's wpa_supplicant started", strings.Join(calls, "\n"))
	}
	if b, _ := os.ReadFile(f.file("/etc/NetworkManager/conf.d/90-sentinel.conf")); !strings.Contains(string(b), "unmanaged-devices=interface-name:wlan0\n") {
		t.Errorf("NetworkManager's file:\n%s", b)
	}
	if b, _ := os.ReadFile(f.file(service.WPAConf)); !strings.Contains(string(b), "ctrl_interface=DIR=/run/sentinel-wpa GROUP=sentinel") {
		t.Errorf("wpa_supplicant's file:\n%s", b)
	}
	if b, _ := os.ReadFile(f.file("/etc/systemd/system/" + service.UnitWPA)); !strings.Contains(string(b), "-i %i") {
		t.Errorf("the unit:\n%s", b)
	}

	// Installed again, nothing about NetworkManager changes.
	f.rec = &oscmd.Recorder{}
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(f.rec.Calls(), "systemctl try-reload-or-restart NetworkManager.service") {
		t.Error("a second install reloaded NetworkManager")
	}

	// systemctl enable's link, which the recorder didn't make.
	wants := f.file("/etc/systemd/system/multi-user.target.wants")
	os.MkdirAll(wants, 0o755)
	os.WriteFile(filepath.Join(wants, "sentinel-wpa@wlan0.service"), nil, 0o644)

	f.rec = &oscmd.Recorder{}
	if _, err := f.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.rec.Calls(), "systemctl disable --now sentinel-wpa@wlan0.service") {
		t.Errorf("uninstall didn't stop the radio's wpa_supplicant:\n%s", strings.Join(f.rec.Calls(), "\n"))
	}
	for _, p := range []string{"/etc/NetworkManager/conf.d/90-sentinel.conf", service.WPAConf, "/etc/systemd/system/" + service.UnitWPA} {
		if _, err := os.Stat(f.file(p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
}

// On a Pi, install lets the group sentinel set the board's LEDs, now and
// at every boot, and uninstall gives them back to root.
func TestInstallLetsTheSentinelSetItsLED(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)
	if err := os.MkdirAll(f.file("/etc/udev/rules.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ACT", "PWR", "mmc0::"} {
		dir := f.file("/sys/class/leds/" + name)
		os.MkdirAll(dir, 0o755)
		for _, file := range []string{"brightness", "trigger"} {
			os.WriteFile(filepath.Join(dir, file), nil, 0o644)
		}
	}

	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	rules, err := os.ReadFile(f.file(service.LEDRules))
	if err != nil || !strings.Contains(string(rules), `KERNEL=="ACT|PWR|led0|led1|sentinel:*"`) || !strings.Contains(string(rules), "chgrp sentinel") {
		t.Errorf("the udev rule:\n%s (%v)", rules, err)
	}
	if !slices.Contains(f.rec.Calls(), "udevadm control --reload") {
		t.Errorf("udev wasn't reloaded: %v", f.rec.Calls())
	}
	want := []string{"/sys/class/leds/ACT/brightness :990", "/sys/class/leds/ACT/trigger :990", "/sys/class/leds/PWR/brightness :990", "/sys/class/leds/PWR/trigger :990"}
	for _, w := range want {
		if !slices.Contains(f.chowned, w) {
			t.Errorf("%s not given to the group; chowned %v", w, f.chowned)
		}
	}
	if slices.ContainsFunc(f.chowned, func(p string) bool { return strings.Contains(p, "mmc0") }) {
		t.Error("an LED the sentinel doesn't use was given to it")
	}
	if info, _ := os.Stat(f.file("/sys/class/leds/ACT/brightness")); info.Mode().Perm() != 0o664 {
		t.Errorf("brightness mode %v", info.Mode())
	}

	// Again: the rule is as it was, so udev isn't reloaded.
	before := len(f.rec.Calls())
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(f.rec.Calls()[before:], "udevadm control --reload") {
		t.Error("udev reloaded for a rule that didn't change")
	}

	f.chowned = nil
	if _, err := f.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.file(service.LEDRules)); err == nil {
		t.Error("the udev rule is still there")
	}
	if !slices.Contains(f.chowned, "/sys/class/leds/PWR/trigger :0") {
		t.Errorf("the LEDs weren't given back to root: %v", f.chowned)
	}
	if info, _ := os.Stat(f.file("/sys/class/leds/ACT/brightness")); info.Mode().Perm() != 0o644 {
		t.Errorf("brightness mode %v after uninstall", info.Mode())
	}
}

// Where the system's wpa_supplicant lets a group use its control sockets,
// the service gets that group, so the link radio's join phases are read
// (#78): on dhcpcd's Wi-Fi they exist nowhere else. A name that isn't a
// plain group name is never written into the unit.
func TestInstallGivesTheServiceTheSupplicantsGroup(t *testing.T) {
	for _, c := range []struct {
		group string
		found bool
		want  string
	}{
		{"netdev", true, "SupplementaryGroups=systemd-journal netdev"},
		{"", false, "SupplementaryGroups=systemd-journal"},
		{"netdev\nExecStartPre=/bin/false", true, "SupplementaryGroups=systemd-journal"},
	} {
		f := newFakeHost(t)
		f.CtrlGroup = func() (string, bool) { return c.group, c.found }
		if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
			t.Fatal(err)
		}
		unit, _ := os.ReadFile(f.file("/etc/systemd/system/sentinel.service"))
		if !strings.Contains(string(unit), "\n"+c.want+"\n") || strings.Contains(string(unit), "ExecStartPre") {
			t.Errorf("with the group %q, sentinel.service says:\n%s\nwant %q", c.group, unit, c.want)
		}
	}
}

// An update replaces the binary alone, so the new one's helper brings the
// units up to what it writes, and restarts the service only when its own
// unit changed: asked again, it does nothing. A sentinel installed before
// #85 gets the supplicant's group this way, without a person.
func TestARefreshBringsTheUnitsUpToDate(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	unit := f.file("/etc/systemd/system/sentinel.service")
	if b, _ := os.ReadFile(unit); strings.Contains(string(b), "netdev") {
		t.Fatalf("the old unit already has the group:\n%s", b)
	}

	// The new version knows the group.
	f.CtrlGroup = func() (string, bool) { return "netdev", true }
	service.Ask(f.file(service.StateDir), service.RequestRefresh)
	before := len(f.rec.Calls())
	done, _, err := f.Handle(t.Context())
	if err != nil || !slices.Equal(done, []service.Request{service.RequestRefresh}) {
		t.Fatalf("handle = %v, %v", done, err)
	}
	if got := f.rec.Calls()[before:]; !slices.Equal(got, []string{"systemctl daemon-reload", "systemctl restart sentinel.service"}) {
		t.Errorf("the refresh ran %v", got)
	}
	if b, _ := os.ReadFile(unit); !strings.Contains(string(b), "\nSupplementaryGroups=systemd-journal netdev\n") {
		t.Errorf("after the refresh, sentinel.service says:\n%s", b)
	}

	// The restarted service asks again, and nothing happens.
	service.Ask(f.file(service.StateDir), service.RequestRefresh)
	before = len(f.rec.Calls())
	if _, _, err := f.Handle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.rec.Calls()[before:]; len(got) != 0 {
		t.Errorf("a refresh with nothing to change ran %v", got)
	}
}

// While an update is on probation the units stay as they are: the
// rollback puts back the binary alone, and the old one must still start.
func TestARefreshWaitsForProbation(t *testing.T) {
	f := newFakeHost(t)
	enrol(t, f)
	if _, err := f.Install(t.Context(), program(t, "v1")); err != nil {
		t.Fatal(err)
	}
	unit := f.file("/etc/systemd/system/sentinel.service")
	old, _ := os.ReadFile(unit)

	if err := os.MkdirAll(f.file(service.HelperDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.file(service.HelperDir+"/probation.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !service.OnProbation(f.Root) {
		t.Fatal("OnProbation doesn't see the probation")
	}

	f.CtrlGroup = func() (string, bool) { return "netdev", true }
	before := len(f.rec.Calls())
	changed, err := f.RefreshUnits(t.Context())
	if changed || !errors.Is(err, service.ErrOnProbation) {
		t.Errorf("refresh on probation = %v, %v", changed, err)
	}
	if got := f.rec.Calls()[before:]; len(got) != 0 {
		t.Errorf("a refresh on probation ran %v", got)
	}
	if now, _ := os.ReadFile(unit); string(now) != string(old) {
		t.Errorf("a refresh on probation changed the unit:\n%s", now)
	}
}
