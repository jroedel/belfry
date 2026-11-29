// Linux only, like service_test.go, whose fakeHost this uses.

//go:build linux

package service_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/foundation/selfupdate"
	"github.com/jroedel/belfry/foundation/sshsig"
)

// A "binary" here is text: the fake smoke test returns its contents, which
// is what `sentinel version` would print.
func versionLine(v string) string {
	return "sentinel " + v + " " + runtime.GOOS + "/" + runtime.GOARCH + " release-key none\n"
}

// updater is a fakeHost installed with version v0.1.0 and a release key.
type updater struct {
	*fakeHost
	priv ed25519.PrivateKey
	now  time.Time
}

func newUpdater(t *testing.T) *updater {
	t.Helper()
	f := newFakeHost(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	u := &updater{fakeHost: f, priv: priv, now: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}
	f.Version, f.Key = "v0.1.0", pub
	f.Now = func() time.Time { return u.now }
	f.Smoke = func(_ context.Context, path string, _ ...string) (string, error) {
		b, err := os.ReadFile(path)
		return string(b), err
	}
	if _, err := f.Install(t.Context(), program(t, versionLine("v0.1.0"))); err != nil {
		t.Fatal(err)
	}
	return u
}

// stage puts a release whose binary says line into UpdateDir, signed with
// key, as the service would leave it.
func (u *updater) stage(t *testing.T, line string, key ed25519.PrivateKey) {
	t.Helper()
	dir := u.file(service.UpdateDir)
	os.MkdirAll(dir, 0o700)
	sum := sha256.Sum256([]byte(line))
	sums := fmt.Appendf(nil, "%s  %s\n", hex.EncodeToString(sum[:]), service.Asset())
	digest := sha512.Sum512(sums)
	sig := ed25519.Sign(key, sshsig.SignedData(service.Namespace, "", "sha512", digest[:]))
	os.WriteFile(filepath.Join(dir, service.Asset()), []byte(line), 0o600)
	os.WriteFile(filepath.Join(dir, selfupdate.SumsFile), sums, 0o600)
	os.WriteFile(filepath.Join(dir, selfupdate.SigFile), sshsig.Armor(key.Public().(ed25519.PublicKey), service.Namespace, "sha512", sig), 0o600)
}

func (u *updater) installed() string {
	b, _ := os.ReadFile(u.file(service.Bin))
	return strings.Fields(string(b))[1]
}

func TestAnUpdateIsInstalledAndKeptWhenHealthy(t *testing.T) {
	u := newUpdater(t)
	u.stage(t, versionLine("v0.2.0"), u.priv)
	service.Ask(u.file(service.StateDir), service.RequestUpdate)
	before := len(u.rec.Calls())

	done, _, err := u.Handle(t.Context())
	if err != nil || !slices.Equal(done, []service.Request{service.RequestUpdate}) {
		t.Fatalf("handle = %v, %v", done, err)
	}
	if u.installed() != "v0.2.0" {
		t.Errorf("installed %s", u.installed())
	}
	want := []string{
		"systemctl stop sentinel-rollback.timer",
		"systemd-run --unit=sentinel-rollback --on-active=3m0s --timer-property=AccuracySec=1s /opt/sentinel/sentinel.old helper rollback",
		"systemctl restart sentinel.service",
	}
	if got := u.rec.Calls()[before:]; !slices.Equal(got, want) {
		t.Errorf("ran:\n%s", strings.Join(got, "\n"))
	}
	if entries, _ := os.ReadDir(u.file(service.UpdateDir)); len(entries) != 0 {
		t.Errorf("staged files left behind: %v", entries)
	}

	// A second update waits for this one to prove itself.
	u.stage(t, versionLine("v0.3.0"), u.priv)
	if _, err := u.Update(t.Context()); !errors.Is(err, service.ErrOnProbation) {
		t.Errorf("an update on probation = %v; want ErrOnProbation", err)
	}

	// The new service reached belfry: the marker, after probation began.
	u.now = u.now.Add(time.Minute)
	os.WriteFile(u.file(service.HealthyFile), nil, 0o600)
	os.Chtimes(u.file(service.HealthyFile), u.now, u.now)
	u.now = u.now.Add(2 * time.Minute)

	out, err := u.Settle(t.Context())
	if err != nil || out.Result != "updated" || out.From != "v0.1.0" || out.To != "v0.2.0" {
		t.Fatalf("settle = %+v, %v", out, err)
	}
	if _, err := os.Stat(u.file(service.Bin) + ".old"); err == nil {
		t.Error("the old version was kept after probation passed")
	}
	if last, ok := service.LastOutcome(u.Root); !ok || last.Result != "updated" {
		t.Errorf("last outcome = %+v, %v", last, ok)
	}
	if out, err := u.Settle(t.Context()); err != nil || out.Result != "" {
		t.Errorf("settling again = %+v, %v; want nothing", out, err)
	}
}

func TestAnUpdateThatNeverReportsIsRolledBack(t *testing.T) {
	u := newUpdater(t)
	u.stage(t, versionLine("v0.2.0"), u.priv)
	if v, err := u.Update(t.Context()); err != nil || v != "v0.2.0" {
		t.Fatalf("update = %s, %v", v, err)
	}
	// An old marker from before probation counts for nothing.
	os.WriteFile(u.file(service.HealthyFile), nil, 0o600)
	old := u.now.Add(-time.Hour)
	os.Chtimes(u.file(service.HealthyFile), old, old)
	u.now = u.now.Add(3 * time.Minute)
	before := len(u.rec.Calls())

	out, err := u.Settle(t.Context())
	if err != nil || out.Result != "rolled_back" {
		t.Fatalf("settle = %+v, %v", out, err)
	}
	if u.installed() != "v0.1.0" {
		t.Errorf("after rollback, installed %s", u.installed())
	}
	if !slices.Contains(selfupdate.ReadRefused(u.file(service.RefusedFile)), "v0.2.0") {
		t.Error("the rolled-back version isn't refused")
	}
	if got := u.rec.Calls()[before:]; !slices.Equal(got, []string{"systemctl restart sentinel.service"}) {
		t.Errorf("ran %v", got)
	}

	// Offered again, it is refused.
	u.stage(t, versionLine("v0.2.0"), u.priv)
	if _, err := u.Update(t.Context()); !errors.Is(err, selfupdate.ErrUnverified) {
		t.Errorf("a refused version = %v; want ErrUnverified", err)
	}
}

func TestUpdatesThatAreRefused(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(nil)
	other := "linux/amd64"
	if runtime.GOARCH == "amd64" {
		other = "linux/arm64"
	}
	for name, tc := range map[string]struct {
		line string
		key  func(u *updater) ed25519.PrivateKey
	}{
		"signed with another key": {versionLine("v0.2.0"), func(*updater) ed25519.PrivateKey { return otherKey }},
		"an older version":        {versionLine("v0.0.9"), nil},
		"the same version":        {versionLine("v0.1.0"), nil},
		"another architecture":    {"sentinel v0.2.0 " + other + " release-key none", nil},
		"not a sentinel":          {"hello", nil},
	} {
		u := newUpdater(t)
		key := u.priv
		if tc.key != nil {
			key = tc.key(u)
		}
		u.stage(t, tc.line, key)
		before := len(u.rec.Calls())

		if _, err := u.Update(t.Context()); !errors.Is(err, selfupdate.ErrUnverified) {
			t.Errorf("%s = %v; want ErrUnverified", name, err)
		}
		if u.installed() != "v0.1.0" {
			t.Errorf("%s: installed %s", name, u.installed())
		}
		if got := u.rec.Calls()[before:]; len(got) != 0 {
			t.Errorf("%s: ran %v", name, got)
		}
		if _, err := os.Stat(u.file(service.Bin) + ".new"); err == nil {
			t.Errorf("%s: sentinel.new left behind", name)
		}
	}
}

// A symbolic link in the service's folder is not followed, even to a
// genuine release.
func TestTheHelperDoesNotFollowLinks(t *testing.T) {
	u := newUpdater(t)
	u.stage(t, versionLine("v0.2.0"), u.priv)
	real := filepath.Join(t.TempDir(), "elsewhere")
	staged := filepath.Join(u.file(service.UpdateDir), service.Asset())
	os.Rename(staged, real)
	os.Symlink(real, staged)

	if _, err := u.Update(t.Context()); !errors.Is(err, selfupdate.ErrUnverified) {
		t.Errorf("a symlinked binary = %v; want ErrUnverified", err)
	}
	if u.installed() != "v0.1.0" {
		t.Errorf("installed %s", u.installed())
	}
}

func TestABuildWithoutAKeyNeverUpdates(t *testing.T) {
	u := newUpdater(t)
	u.Key = nil
	u.stage(t, versionLine("v0.2.0"), u.priv)
	if _, err := u.Update(t.Context()); !errors.Is(err, selfupdate.ErrNoKey) {
		t.Errorf("no key = %v; want ErrNoKey", err)
	}
}

// Installing by hand overtakes a probation: the binary the person installed
// is the one to keep, and uninstalling removes the helper's folder.
func TestInstallingByHandEndsProbation(t *testing.T) {
	u := newUpdater(t)
	u.stage(t, versionLine("v0.2.0"), u.priv)
	if _, err := u.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Install(t.Context(), program(t, versionLine("v0.2.1"))); err != nil {
		t.Fatal(err)
	}
	if out, err := u.Settle(t.Context()); err != nil || out.Result != "" {
		t.Errorf("settle after a manual install = %+v, %v; want nothing", out, err)
	}
	if u.installed() != "v0.2.1" {
		t.Errorf("installed %s", u.installed())
	}

	if _, err := u.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(u.file(service.HelperDir)); err == nil {
		t.Error("the helper's folder survived uninstall")
	}
}
