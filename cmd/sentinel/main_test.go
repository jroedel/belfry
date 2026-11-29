package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/jroedel/belfry/app/sentinel"
	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/foundation/oscmd"
)

// The release workflow's gate matches this line with
// "sentinel $version linux/amd64 "*" $want".
func TestVersionLine(t *testing.T) {
	version, releaseKey = "v1.2.3", "AAAAC3NzaC1lZDI1NTE5AAAAIGnBHpWfbaa9V0hEU4ziPYRKa7z/A1dMdIs0nL1WjUhl"
	t.Cleanup(func() { version, releaseKey = "v0.0.0-dev", "" })

	var out bytes.Buffer
	if err := run([]string{"version"}, &out, &out); err != nil {
		t.Fatal(err)
	}

	got := strings.TrimSpace(out.String())
	prefix := "sentinel v1.2.3 " + runtime.GOOS + "/" + runtime.GOARCH + " "
	if !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, " SHA256:"+strings.TrimPrefix(fingerprint(releaseKey), "SHA256:")) {
		t.Errorf("version line %q", got)
	}
	if fp := fingerprint(releaseKey); len(fp) != len("SHA256:")+43 {
		t.Errorf("fingerprint %q is not an SSH SHA256 fingerprint", fp)
	}
	if fingerprint("") != "none" {
		t.Error("a build with no key claims one")
	}
	// The key the release workflow stamps in is what self-update checks
	// signatures with.
	if key, err := releaseKeyOf(); err != nil || len(key) != 32 {
		t.Errorf("the stamped key = %x, %v; want an Ed25519 key", key, err)
	}
}

// Without a fixture, run starts the real probes, which only an enrolled
// sentinel does; this one never gets that far, so nothing is probed.
func TestRunBeforeEnrolmentSaysSo(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"run", "--state", t.TempDir()}, &out, &out)
	if !errors.Is(err, sentinel.ErrNotEnrolled) {
		t.Errorf("run before enrolment = %v, want ErrNotEnrolled", err)
	}
}

// asUser runs the test as uid on a machine in a temporary folder, where
// the user sentinel exists and commands are recorded.
func asUser(t *testing.T, uid int) (*oscmd.Recorder, service.Host) {
	t.Helper()
	rec := &oscmd.Recorder{}
	host := service.Host{
		Root: t.TempDir(),
		Run:  rec,
		LookupUser: func(string) (int, int, bool, error) {
			return 990, 990, !slices.Contains(rec.Calls(), "userdel sentinel"), nil
		},
		Chown: func(string, int, int) error { return nil },
	}
	prog := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(prog, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}

	oldEuid, oldHost, oldExe := geteuid, newHost, executable
	geteuid = func() int { return uid }
	newHost = func() (service.Host, error) { return host, nil }
	executable = func() (string, error) { return prog, nil }
	t.Cleanup(func() { geteuid, newHost, executable = oldEuid, oldHost, oldExe })
	return rec, host
}

// Without sudo, enrol refuses before it spends the code: a sentinel
// enrolled but not installed would stop at the next reboot.
func TestEnrolWithoutRootRefusesBeforeSpendingTheCode(t *testing.T) {
	rec, host := asUser(t, 1000)

	var out bytes.Buffer
	err := run([]string{"enrol", "--hub", "https://belfry.example.org", "ABCD-EFGH"}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Errorf("enrol without root = %v, want it to say sudo", err)
	}
	if len(rec.Calls()) != 0 || host.Installed() {
		t.Error("something was installed")
	}
}

// --no-install and --state both mean "run by hand", which needs no root:
// they go straight to belfry, here an address that isn't one.
func TestEnrolInPlaceNeedsNoRoot(t *testing.T) {
	asUser(t, 1000)

	for _, args := range [][]string{
		{"enrol", "--no-install", "--hub", "ftp://belfry.example.org", "ABCD-EFGH"},
		{"enrol", "--state", t.TempDir(), "--hub", "ftp://belfry.example.org", "ABCD-EFGH"},
	} {
		var out bytes.Buffer
		err := run(args, &out, &out)
		if err == nil || strings.Contains(err.Error(), "sudo") {
			t.Errorf("%v = %v, want belfry's address refused", args, err)
		}
	}
}

func TestEnrolRefusesWhenAlreadyEnrolled(t *testing.T) {
	_, host := asUser(t, 0)
	state := filepath.Join(host.Root, service.StateDir)
	os.MkdirAll(state, 0o700)
	os.WriteFile(filepath.Join(state, "identity.json"), []byte("{}"), 0o600)

	var out bytes.Buffer
	err := run([]string{"enrol", "--hub", "https://belfry.example.org", "ABCD-EFGH"}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "uninstall") {
		t.Errorf("enrol on an enrolled machine = %v, want it to say uninstall first", err)
	}
}

func TestInstallAndUninstallNeedRoot(t *testing.T) {
	asUser(t, 1000)
	for _, cmd := range []string{"install", "uninstall", "helper"} {
		var out bytes.Buffer
		if err := run([]string{cmd}, &out, &out); err == nil || !strings.Contains(err.Error(), "sudo") {
			t.Errorf("%s without root = %v, want it to say sudo", cmd, err)
		}
	}
}

func TestInstallThenUninstall(t *testing.T) {
	rec, host := asUser(t, 0)

	var out bytes.Buffer
	if err := run([]string{"install"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !host.Installed() || !strings.Contains(out.String(), "It starts once it is enrolled") {
		t.Errorf("after install, installed %v, said:\n%s", host.Installed(), out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(host.Root, service.Bin)); string(b) != "program" {
		t.Errorf("installed %q", b)
	}

	out.Reset()
	if err := run([]string{"uninstall"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if host.Installed() || !strings.Contains(out.String(), "Removed the sentinel") {
		t.Errorf("after uninstall, installed %v, said:\n%s", host.Installed(), out.String())
	}
	if !slices.Contains(rec.Calls(), "userdel sentinel") {
		t.Errorf("ran %v", rec.Calls())
	}

	out.Reset()
	if err := run([]string{"uninstall"}, &out, &out); err != nil || !strings.Contains(out.String(), "No sentinel is installed") {
		t.Errorf("uninstall again = %v, said %q", err, out.String())
	}
}

func TestTheHelperSaysWhatItDid(t *testing.T) {
	_, host := asUser(t, 0)
	service.Ask(filepath.Join(host.Root, service.StateDir), service.RequestDisable)

	var out bytes.Buffer
	if err := run([]string{"helper"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "asked to disable" {
		t.Errorf("helper said %q", out.String())
	}
}

// Uninstalled on its machine, an enrolled sentinel tells belfry first, so
// belfry retires it; when belfry can't be told, it says to retire it in the
// console, and uninstalls all the same.
func TestUninstallSaysGoodbye(t *testing.T) {
	var told int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/sentinel/retire" && strings.HasPrefix(r.Header.Get("Authorization"), "Belfry-Ed25519 ") {
			told++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		hub, want string
	}{
		{srv.URL, "it is retired there"},
		{"http://127.0.0.1:1", "Retire it on its page in the console"},
	} {
		_, host := asUser(t, 0)
		var out bytes.Buffer
		if err := run([]string{"install"}, &out, &out); err != nil {
			t.Fatal(err)
		}
		_, key, _ := ed25519.GenerateKey(nil)
		id, _ := json.Marshal(map[string]any{"sentinel": "0190a5e2-0000-7000-8000-000000000001", "name": "a-hall", "hub": tc.hub, "sign_key": []byte(key), "seal_key": make([]byte, 32)})
		os.WriteFile(filepath.Join(host.Root, service.StateDir, "identity.json"), id, 0o600)

		out.Reset()
		if err := run([]string{"uninstall"}, &out, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), "Removed the sentinel") {
			t.Errorf("with belfry at %s, uninstall said:\n%s", tc.hub, out.String())
		}
	}
	if told != 1 {
		t.Errorf("belfry was told %d times; want once", told)
	}
}
