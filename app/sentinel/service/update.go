package service

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/jroedel/belfry/foundation/install"
	"github.com/jroedel/belfry/foundation/selfupdate"
)

// Self-update, the helper's half (docs/11, "Sentinels update themselves").
// The service finds a release, stages it in UpdateDir and verifies it,
// then asks for RequestUpdate. The helper, as root:
//
//  1. copies the staged files out of the service's folder into its own,
//     regular files only, and verifies them again there, against the key
//     compiled into the helper, so nothing can change between the check
//     and the install;
//  2. copies the binary to sentinel.new and runs `sentinel.new version`,
//     which must say this architecture and a version newer than the
//     helper's own and not refused (SHA256SUMS names files, not versions,
//     so the version comes from the signed binary itself);
//  3. swaps it in with two renames, keeping sentinel.old;
//  4. writes the probation record, arms a timer that runs `sentinel.old
//     helper rollback` in 3 minutes, and restarts the service.
//
// The timer runs the old binary, not the new one, so that a new version
// too broken to run still gets rolled back. Settle (that rollback) keeps
// the new version if the service wrote the healthy marker after probation
// began, which it does once belfry has acknowledged a batch; otherwise it
// puts the old one back and refuses the new one. Either way it leaves the
// outcome in LastFile, which the service reports to belfry once.

// Where self-update keeps its files. UpdateDir is the service's to write;
// HelperDir is root's, readable by the service so it can see what is
// refused and what happened last.
const (
	UpdateDir   = StateDir + "/update"
	HelperDir   = "/var/lib/sentinel-helper"
	HealthyFile = UpdateDir + "/healthy"
	RefusedFile = HelperDir + "/refused"
	LastFile    = HelperDir + "/last.json"

	probationFile = HelperDir + "/probation.json"
	stagedDir     = HelperDir + "/staged"
	rollbackUnit  = "sentinel-rollback"
)

// Where releases come from, and how they are signed: the release workflow
// signs SHA256SUMS with `ssh-keygen -Y sign -n belfry-release`.
const (
	Repository = "jroedel/belfry"
	Namespace  = "belfry-release"
)

// probationFor is how long a new version has to prove itself.
const probationFor = 3 * time.Minute

// Asset is what a release calls the binary for this machine.
func Asset() string {
	name := "sentinel-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// ErrOnProbation means an update is installed and not yet proven; the next
// waits for it.
var ErrOnProbation = errors.New("the last update is still on probation; the next one waits for it")

// Outcome is how an update ended, in LastFile.
type Outcome struct {
	Result string    `json:"result"` // "updated" or "rolled_back"
	From   string    `json:"from"`
	To     string    `json:"to"`
	At     time.Time `json:"at"`
}

type probation struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	Began time.Time `json:"began"`
}

func (h Host) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

// Update installs the staged release, and reports the version it
// installed. See the top of this file for the steps.
func (h Host) Update(ctx context.Context) (string, error) {
	if len(h.Key) == 0 {
		return "", selfupdate.ErrNoKey
	}
	if OnProbation(h.Root) {
		return "", ErrOnProbation
	}
	if err := os.MkdirAll(h.path(HelperDir), 0o755); err != nil {
		return "", err
	}

	staged := h.path(stagedDir)
	defer os.RemoveAll(staged)
	defer h.clearStaged()
	if err := selfupdate.Collect(h.path(UpdateDir), staged, Asset()); err != nil {
		return "", err
	}
	if err := selfupdate.Verify(staged, Asset(), h.Key, Namespace); err != nil {
		return "", err
	}

	newBin, err := install.Copy(filepath.Join(staged, Asset()), h.path(BinDir), filepath.Base(Bin)+".new")
	if err != nil {
		return "", err
	}
	version, err := h.smokeTest(ctx, newBin)
	if err != nil {
		os.Remove(newBin)
		return "", err
	}

	if err := h.swap(newBin); err != nil {
		return "", err
	}

	p := probation{From: h.Version, To: version, Began: h.now()}
	os.Remove(h.path(HealthyFile))
	if err := writeJSON(h.path(probationFile), p, 0o600); err != nil {
		return version, fmt.Errorf("installed %s, but couldn't put it on probation, so it won't be rolled back if it fails: %w", version, err)
	}

	u := h.units()
	// A timer left from an earlier update would make systemd-run refuse.
	_ = u.Ctl(ctx, "stop", rollbackUnit+".timer")
	if err := h.Run.Run(ctx, "systemd-run", "--unit="+rollbackUnit, "--on-active="+probationFor.String(),
		"--timer-property=AccuracySec=1s", Bin+".old", "helper", "rollback"); err != nil {
		return version, fmt.Errorf("installed %s, but couldn't arm its rollback: %w", version, err)
	}
	return version, u.Ctl(ctx, "restart", UnitService)
}

// smokeTest runs the new binary's `version` and checks what it says:
// "sentinel <version> <os>/<arch> …".
func (h Host) smokeTest(ctx context.Context, path string) (string, error) {
	smoke := h.Smoke
	if smoke == nil {
		smoke = selfupdate.Run
	}
	out, err := smoke(ctx, path, "version")
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	switch {
	case len(f) < 3 || f[0] != "sentinel":
		return "", fmt.Errorf("%w: the new binary says %q, not what a sentinel says", selfupdate.ErrUnverified, strings.TrimSpace(out))
	case f[2] != runtime.GOOS+"/"+runtime.GOARCH:
		return "", fmt.Errorf("%w: the new binary is for %s, and this is %s/%s", selfupdate.ErrUnverified, f[2], runtime.GOOS, runtime.GOARCH)
	case !selfupdate.Newer(h.Version, f[1]):
		return "", fmt.Errorf("%w: the new binary is %s, which isn't newer than %s", selfupdate.ErrUnverified, f[1], h.Version)
	case slices.Contains(selfupdate.ReadRefused(h.path(RefusedFile)), f[1]):
		return "", fmt.Errorf("%w: %s was rolled back here before", selfupdate.ErrUnverified, f[1])
	}
	return f[1], nil
}

// swap puts newBin in place of Bin, keeping the old one as Bin.old, and
// puts the old one back if the second rename fails: a machine with no
// sentinel can't update itself out of it.
func (h Host) swap(newBin string) error {
	bin, old := h.path(Bin), h.path(Bin)+".old"
	os.Remove(old)
	if err := os.Rename(bin, old); err != nil {
		os.Remove(newBin)
		return fmt.Errorf("couldn't move the running sentinel aside; nothing changed: %w", err)
	}
	if err := os.Rename(newBin, bin); err != nil {
		if back := os.Rename(old, bin); back != nil {
			return fmt.Errorf("installing failed (%w) and the previous version couldn't be put back (%w); it is at %s", err, back, old)
		}
		return fmt.Errorf("couldn't install the update; the previous version is back: %w", err)
	}
	return nil
}

func (h Host) clearStaged() {
	for _, n := range []string{Asset(), selfupdate.SumsFile, selfupdate.SigFile} {
		os.Remove(filepath.Join(h.path(UpdateDir), n))
	}
}

// Settle ends a probation: `sentinel.old helper rollback`, run by the
// timer Update armed. It keeps the new version if the service wrote the
// healthy marker after probation began, and otherwise puts the old one
// back, refuses the new one, and restarts. It reports what it did; with no
// probation, nothing.
func (h Host) Settle(ctx context.Context) (Outcome, error) {
	var p probation
	b, err := os.ReadFile(h.path(probationFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Outcome{}, nil
	}
	if err != nil {
		return Outcome{}, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		os.Remove(h.path(probationFile))
		return Outcome{}, fmt.Errorf("the probation record was damaged, and is removed: %w", err)
	}

	out := Outcome{From: p.From, To: p.To, At: h.now()}
	if info, err := os.Lstat(h.path(HealthyFile)); err == nil && !info.ModTime().Before(p.Began) {
		out.Result = "updated"
		os.Remove(h.path(Bin) + ".old")
		os.Remove(h.path(probationFile))
		return out, writeJSON(h.path(LastFile), out, 0o644)
	}

	out.Result = "rolled_back"
	var errs []error
	errs = append(errs, selfupdate.Refuse(h.path(RefusedFile), p.To))
	if err := os.Rename(h.path(Bin)+".old", h.path(Bin)); err != nil {
		return out, fmt.Errorf("%s didn't prove itself, but the previous version couldn't be put back: %w", p.To, err)
	}
	os.Remove(h.path(probationFile))
	errs = append(errs, writeJSON(h.path(LastFile), out, 0o644))
	errs = append(errs, h.units().Ctl(ctx, "restart", UnitService))
	return out, errors.Join(errs...)
}

// endProbation forgets a probation a person overtook by installing by
// hand: the binary they installed is the one to keep.
func (h Host) endProbation(ctx context.Context) {
	if _, err := os.Stat(h.path(probationFile)); err != nil {
		return
	}
	_ = h.units().Ctl(ctx, "stop", rollbackUnit+".timer")
	os.Remove(h.path(probationFile))
	os.Remove(h.path(Bin) + ".old")
}

// OnProbation reports whether an update is installed and not yet kept or
// rolled back, on the machine under root ("" on a real one). The service
// can see it as well as the helper: HelperDir is readable.
func OnProbation(root string) bool {
	_, err := os.Stat(filepath.Join(root, probationFile))
	return err == nil
}

// LastOutcome is how the last update ended, for the service to report.
func LastOutcome(root string) (Outcome, bool) {
	var o Outcome
	b, err := os.ReadFile(filepath.Join(root, LastFile))
	if err != nil || json.Unmarshal(b, &o) != nil || o.Result == "" {
		return Outcome{}, false
	}
	return o, true
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
