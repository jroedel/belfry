// Command sentinel is belfry's sentinel (docs/04): it sits on a network its
// admins are authorized to test, and reports what it sees to belfry.
//
//	sentinel version
//	sentinel enrol [--hub HOST] [--state DIR] CODE
//	sentinel run   [--state DIR] [--fixture FILE] [--every DURATION]
//
// install, uninstall, uplink and update arrive with the milestones that
// need them (docs/01, "Order of work").
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/jroedel/belfry/app/sentinel"
	"github.com/jroedel/belfry/app/sentinel/fixture"
	"github.com/jroedel/belfry/app/sentinel/hub"
	"github.com/jroedel/belfry/business/stores/lite/outbox"
	"github.com/jroedel/belfry/foundation/logger"
)

// Stamped in by the release build (Makefile, SENTINEL_LDFLAGS).
var (
	version    = "v0.0.0-dev"
	releaseKey = ""
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "sentinel:", err)

		if _, ok := errors.AsType[usageError](err); ok {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

const usage = `usage:
  sentinel version
  sentinel enrol [--hub HOST] [--state DIR] CODE
  sentinel run   [--state DIR] [--fixture FILE] [--every DURATION]`

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError{usage}
	}

	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return nil
	case "enrol", "enroll":
		return enrol(args[1:], stdout)
	case "run":
		return runSentinel(args[1:], stderr)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return nil
	}

	return usageError{fmt.Sprintf("%q is not a sentinel command\n%s", args[0], usage)}
}

// versionLine is what `sentinel version` prints, and what the release
// workflow's gate reads: the version, the platform, and the fingerprint of
// the release key compiled in, as `ssh-keygen -l` and `scripts/releasekey
// fingerprint` print it.
func versionLine() string {
	return fmt.Sprintf("sentinel %s %s/%s release-key %s", version, runtime.GOOS, runtime.GOARCH, fingerprint(releaseKey))
}

func fingerprint(key string) string {
	blob, err := base64.StdEncoding.DecodeString(key)
	if key == "" || err != nil {
		return "none"
	}

	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// defaultState is where a sentinel keeps its identity and outbox: docs/11's
// /var/lib/sentinel, and docs/13's folder under ProgramData on Windows.
func defaultState() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "belfry-sentinel")
	}
	return "/var/lib/sentinel"
}

func enrol(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enrol", flag.ContinueOnError)
	hubAddr := fs.String("hub", hub.Default, "belfry's host name")
	state := fs.String("state", defaultState(), "where the sentinel keeps its identity and outbox")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 1 {
		return usageError{"enrol takes one enrolment code, like ABCD-EFGH, from the site's page in belfry's console"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	id, err := sentinel.Enrol(ctx, *state, *hubAddr, fs.Arg(0), version)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Enrolled as %s with %s. Its identity is in %s.\n", id.Name, id.Hub, *state)
	return nil
}

func runSentinel(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	state := fs.String("state", defaultState(), "where the sentinel keeps its identity and outbox")
	fixturePath := fs.String("fixture", "", "replay this fixture file instead of reading interfaces (docs/11, \"Testing without a site\")")
	every := fs.Duration("every", 0, "how often to send a batch; the site's setting when not given")
	level := fs.String("log", "info", "log level: debug, info, warn or error")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}

	lvl, err := logger.Level(*level)
	if err != nil {
		return usageError{err.Error()}
	}
	log := logger.New(stderr, lvl)

	// With a fixture, the fixture is all there is: nothing touches the
	// network it runs on, which is what development and tests need
	// (docs/11). Without one, the passive probes run against the site's
	// targets; reading the link itself and scanning arrive later, and
	// until then the log says so rather than anything standing in for
	// them.
	var (
		src    sentinel.Source
		prober *sentinel.Prober
	)
	if *fixturePath != "" {
		f, err := fixture.Load(*fixturePath)
		if err != nil {
			return err
		}
		src = f
	} else {
		prober = &sentinel.Prober{Log: log}
		src = prober
	}

	id, err := sentinel.LoadIdentity(*state)
	if err != nil {
		return err
	}
	base, err := hub.Parse(id.Hub)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	box, err := outbox.Open(ctx, filepath.Join(*state, "outbox.db"))
	if err != nil {
		return err
	}
	defer box.Close()

	log.Info("starting", "version", version, "sentinel", id.Name, "hub", id.Hub, "source", src.Name())
	if prober != nil {
		log.Warn("this build reads no link state or scans yet; only the passive probes run")
	}

	r := &sentinel.Runner{
		Log:     log,
		Client:  sentinel.NewClient(base, id),
		Outbox:  box,
		Sources: []sentinel.Source{src},
		Version: version,
		ID:      id,
		Dir:     *state,
		Every:   *every,
	}
	if prober != nil {
		prober.Settings = r.Settings
	}
	return r.Run(ctx)
}
