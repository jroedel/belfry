// Command sentinel is belfry's sentinel (docs/04): it sits on a network its
// admins are authorized to test, and reports what it sees to belfry.
//
//	sudo ./sentinel enrol [--hub HOST] CODE
//	sudo sentinel install
//	sudo sentinel uninstall
//	sentinel version
//	sentinel enrol --no-install [--hub HOST] [--state DIR] CODE
//	sentinel run   [--state DIR] [--fixture FILE] [--every DURATION]
//	sentinel helper [rollback]
//
// The first line is the whole installation (docs/11, "Installing a
// sentinel"): run once as root, enrol enrols the sentinel, installs it as a
// service that starts at every boot, and starts it. --no-install, or a
// --state of its own, enrols in place instead, for development and fixture
// mode. helper is the root helper systemd runs on the service's behalf.
//
// uplink and update arrive with the milestones that need them (docs/01,
// "Order of work").
package main

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jroedel/belfry/app/sentinel"
	"github.com/jroedel/belfry/app/sentinel/fixture"
	"github.com/jroedel/belfry/app/sentinel/hub"
	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/business/stores/lite/outbox"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/ifaces"
	"github.com/jroedel/belfry/foundation/led"
	"github.com/jroedel/belfry/foundation/logger"
	"github.com/jroedel/belfry/foundation/netinfo"
	"github.com/jroedel/belfry/foundation/portlisten"
	"github.com/jroedel/belfry/foundation/selfupdate"
	"github.com/jroedel/belfry/foundation/sshsig"
	"github.com/jroedel/belfry/foundation/wifi"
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
		if _, ok := errors.AsType[sentinel.Stopped](err); ok {
			os.Exit(service.ExitStopped)
		}
		os.Exit(1)
	}
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// Seams for the tests: who is running this, the machine it installs on,
// and where this program is.
var (
	geteuid    = os.Geteuid
	newHost    = service.Default
	executable = os.Executable
)

const usage = `usage:
  sudo ./sentinel enrol [--hub HOST] CODE   enrol, install as a service, and start
  sudo sentinel install                     install or replace the binary and the service
  sudo sentinel uninstall                   remove the sentinel from this machine
  sentinel version
  sentinel enrol --no-install [--hub HOST] [--state DIR] CODE
  sentinel run   [--state DIR] [--fixture FILE] [--every DURATION]
  sentinel helper [rollback]                the root helper, run by systemd`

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
	case "install":
		return installSentinel(args[1:], stdout)
	case "uninstall":
		return uninstallSentinel(args[1:], stdout)
	case "helper":
		return helper(args[1:], stdout)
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
	state := fs.String("state", "", "enrol in place, keeping the identity and outbox here, without installing")
	noInstall := fs.Bool("no-install", false, "enrol in place, without installing as a service: for development and fixture mode")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 1 {
		return usageError{"enrol takes one enrolment code, like ABCD-EFGH, from the site's page in belfry's console"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// A service always keeps its state in the one place its unit names, so
	// a --state of its own means the sentinel is run by hand.
	if *noInstall || *state != "" {
		dir := cmp.Or(*state, defaultState())
		id, err := sentinel.Enrol(ctx, dir, *hubAddr, fs.Arg(0), version)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Enrolled as %s with %s. Its identity is in %s.\n", id.Name, id.Hub, dir)
		return nil
	}

	// Refused before the code is spent: a sentinel enrolled without being
	// installed would stop at the next reboot, and the code is single use.
	host, err := installer("enrolling installs the sentinel as a service that starts at every boot, which")
	if err != nil {
		return err
	}
	if host.Enrolled() {
		name := "a sentinel"
		if id, err := sentinel.LoadIdentity(service.StateDir); err == nil {
			name = id.Name
		}
		return fmt.Errorf("%s is already enrolled on this machine. To enrol it again, run sudo %s uninstall first; to replace its binary, sudo ./sentinel install", name, service.Bin)
	}
	prog, err := self()
	if err != nil {
		return err
	}

	// Blue while it enrols, and still blue if it fails: not enrolled
	// (docs/04, "The LED"). Only an RGB LED can; a Pi's own have no blue,
	// and are left as they are. Once enrolled, the service takes the LED.
	if l, ok := led.Find(led.Dir, sentinel.LEDPrefix); ok && l.CanShow(led.Blue) && l.Take() == nil {
		_ = l.Show(led.Blue)
	}

	// Enrolled first, so a mistyped or spent code leaves nothing installed.
	id, err := sentinel.Enrol(ctx, service.StateDir, *hubAddr, fs.Arg(0), version)
	if err != nil {
		return err
	}
	started, err := host.Install(ctx, prog)
	if err != nil {
		return fmt.Errorf("enrolled as %s, but installing it failed: %w. Once that is fixed, sudo ./sentinel install finishes the job", id.Name, err)
	}

	fmt.Fprintf(stdout, "Enrolled as %s with %s, and installed as the service sentinel.\n", id.Name, id.Hub)
	installed(stdout, host, started)
	return nil
}

// installer is the machine to install on, if this user may: what says what
// needs root.
func installer(what string) (service.Host, error) {
	host, err := newHost()
	if err != nil {
		return service.Host{}, err
	}
	if geteuid() != 0 {
		return service.Host{}, fmt.Errorf("%s needs root: run it again with sudo in front", what)
	}
	return host, nil
}

// self is this program's own file, which is what gets installed.
func self() (string, error) {
	p, err := executable()
	if err != nil {
		return "", fmt.Errorf("couldn't find this program's own file to install it: %w", err)
	}
	return filepath.EvalSymlinks(p)
}

func installed(stdout io.Writer, host service.Host, started bool) {
	if radios := host.StanceRadioNames(); len(radios) > 0 {
		fmt.Fprintf(stdout, "For stances it joins networks on %s, with a wpa_supplicant of its own; NetworkManager leaves %s alone.\n",
			strings.Join(radios, ", "), map[bool]string{true: "it", false: "them"}[len(radios) == 1])
	}
	if started {
		fmt.Fprintln(stdout, "It is running now and starts at every boot; nothing more needs doing.")
	} else {
		fmt.Fprintf(stdout, "It starts once it is enrolled: sudo %s enrol --hub <belfry> CODE, with a code from the site's page in belfry's console.\n", service.Bin)
	}
	fmt.Fprintf(stdout, "Program: %s. State: %s.\n", service.Bin, service.StateDir)
	fmt.Fprintln(stdout, "To watch it: systemctl status sentinel, and journalctl -u sentinel -f.")
	fmt.Fprintf(stdout, "To remove it: Uninstall on its page in belfry's console, or sudo %s uninstall here.\n", service.Bin)
}

func installSentinel(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return usageError{"install takes no arguments"}
	}
	host, err := installer("installing the sentinel as a service")
	if err != nil {
		return err
	}
	prog, err := self()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	started, err := host.Install(ctx, prog)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Installed %s as the service sentinel.\n", version)
	installed(stdout, host, started)
	return nil
}

func uninstallSentinel(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return usageError{"uninstall takes no arguments"}
	}
	host, err := installer("removing the sentinel")
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	goodbye(ctx, filepath.Join(host.Root, service.StateDir), stdout)

	found, err := host.Uninstall(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("the sentinel is only partly removed: %w. Running uninstall again removes the rest", err)
	case !found:
		fmt.Fprintln(stdout, "No sentinel is installed on this machine.")
	default:
		fmt.Fprintf(stdout, "Removed the sentinel: its service, %s, %s with its identity, and the user %s.\n", service.BinDir, service.StateDir, service.User)
	}
	return nil
}

// goodbye tells belfry the sentinel enrolled in state is going, so belfry
// retires it and its page says so. Being unable to is no reason not to
// uninstall: the person is told to retire it in the console instead.
func goodbye(ctx context.Context, state string, stdout io.Writer) {
	id, err := sentinel.LoadIdentity(state)
	if err != nil {
		return
	}
	base, err := hub.Parse(id.Hub)
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		err = sentinel.NewClient(base, id).Goodbye(ctx)
	}
	if err != nil {
		fmt.Fprintf(stdout, "belfry couldn't be told that %s is going (%v). Retire it on its page in the console.\n", id.Name, err)
		return
	}
	fmt.Fprintf(stdout, "Told %s that %s is going; it is retired there.\n", id.Hub, id.Name)
}

// helper is the root helper: systemd starts it when the service asks for
// something, and it prints what it did to the journal.
func helper(args []string, stdout io.Writer) error {
	rollback := len(args) == 1 && args[0] == "rollback"
	if len(args) != 0 && !rollback {
		return usageError{"helper takes nothing, or rollback"}
	}
	host, err := installer("the helper")
	if err != nil {
		return err
	}
	host.Version = version
	host.Key, _ = releaseKeyOf()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// rollback is the timer an update armed: keep the new version, or put
	// this one back (app/sentinel/service, update.go).
	if rollback {
		out, err := host.Settle(ctx)
		if out.Result != "" {
			fmt.Fprintf(stdout, "the update from %s to %s: %s\n", out.From, out.To, out.Result)
		}
		return err
	}

	done, unknown, err := host.Handle(ctx)
	for _, name := range unknown {
		fmt.Fprintf(stdout, "ignored a request this version doesn't know: %q\n", name)
	}
	for _, r := range done {
		fmt.Fprintf(stdout, "asked to %s\n", r)
	}
	return err
}

// releaseKeyOf is the release key compiled in, or an error for a build
// without one.
func releaseKeyOf() (ed25519.PublicKey, error) {
	if releaseKey == "" {
		return nil, selfupdate.ErrNoKey
	}
	return sshsig.ParsePublicKey(releaseKey)
}

// selfUpdates is what lets the running sentinel update itself, or why it
// doesn't: only the installed service of a release build with a key does.
// A development build, or a sentinel run by hand, stays what it is.
func selfUpdates() (*sentinel.Updates, string) {
	if !selfupdate.IsRelease(version) {
		return nil, "it is a development build"
	}
	if prog, err := self(); err != nil || prog != service.Bin {
		return nil, "it isn't the installed service at " + service.Bin
	}
	key, err := releaseKeyOf()
	if err != nil {
		return nil, "it was built without a release key"
	}
	c, err := selfupdate.New(selfupdate.Config{
		Current: version, Key: key, Namespace: service.Namespace,
		Repository: service.Repository, Asset: service.Asset(),
		Refused: selfupdate.ReadRefused(service.RefusedFile),
	})
	if err != nil {
		return nil, err.Error()
	}
	return &sentinel.Updates{
		Checker:     c,
		Last:        func() (service.Outcome, bool) { return service.LastOutcome("") },
		OnProbation: func() bool { return service.OnProbation("") },
	}, ""
}

func runSentinel(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	state := fs.String("state", defaultState(), "where the sentinel keeps its identity and outbox")
	fixturePath := fs.String("fixture", "", "replay this fixture file instead of reading interfaces (docs/11, \"Testing without a site\")")
	every := fs.Duration("every", 0, "how often to send a batch; the site's setting when not given")
	level := fs.String("log", "info", "log level: debug, info, warn or error")
	only := fs.String("iface", "", "watch only these interfaces, comma-separated; every one but the loopback and the virtual ones when not given")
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
	// targets and the link reader reads the interfaces (docs/04).
	var (
		sources []sentinel.Source
		prober  *sentinel.Prober
		link    *sentinel.LinkWatch

		// check.now and scan.now ring these; a fixture has neither, and
		// refuses both.
		checkNow, scanNow *sentinel.Bell

		// probing is what the probers know is failing; a fixture has none.
		probing *sentinel.Probing
	)
	if *fixturePath != "" {
		f, err := fixture.Load(*fixturePath)
		if err != nil {
			return err
		}
		sources = append(sources, f)
	} else {
		checkNow, scanNow = &sentinel.Bell{}, &sentinel.Bell{}
		probing = &sentinel.Probing{}
		prober = &sentinel.Prober{Log: log, Asked: checkNow, Probing: probing}
		link = &sentinel.LinkWatch{Log: log, Ifaces: ifaces.System().List, WiFi: openWiFi(log), Route: netinfo.DefaultRoute}
		scan := &sentinel.ScanWatch{Log: log, WiFi: openWiFi(log), Asked: scanNow}
		for _, r := range []wifi.Reader{link.WiFi, scan.WiFi} {
			if r != nil {
				defer r.Close()
			}
		}
		if *only != "" {
			link.Only = strings.Split(*only, ",")
			scan.Only = link.Only
		}
		sources = append(sources, prober, link, scan, &sentinel.JournalWatch{Log: log})

		// Port listen is always on where it is built: Linux, with
		// CAP_NET_RAW (docs/04). Elsewhere it isn't started, rather than
		// reporting every minute that it can't run (docs/13).
		if runtime.GOOS == "linux" {
			sources = append(sources, &sentinel.PortWatch{Log: log, Ifaces: ifaces.System().List, Listen: portlisten.Listen, Only: link.Only})
		}
		// Join phases come from the system's wpa_supplicant, which is
		// Linux's (docs/04); Windows has its own (docs/13).
		if runtime.GOOS == "linux" && link.WiFi != nil {
			sources = append(sources, &sentinel.JoinWatch{Log: log, Radios: link.WiFi.Interfaces, Only: link.Only, LocalDir: *state})
		}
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

	names := make([]string, 0, len(sources))
	for _, s := range sources {
		names = append(names, s.Name())
	}
	log.Info("starting", "version", version, "sentinel", id.Name, "hub", id.Hub, "sources", strings.Join(names, ","))

	r := &sentinel.Runner{
		Log:     log,
		Client:  sentinel.NewClient(base, id),
		Outbox:  box,
		Sources: sources,
		Version: version,
		ID:      id,
		Dir:     *state,
		Every:   *every,

		CheckNow: checkNow,
		ScanNow:  scanNow,
		Probing:  probing,
	}
	if prober != nil {
		prober.Settings = r.Settings
	}
	if link != nil {
		link.Settings = r.Settings
		link.Capabilities = r.SetCapabilities
		link.VLANs = runtime.GOOS == "linux"
	}
	// The LED, on a box that has one (docs/04). A fixture leaves the
	// development machine's own alone.
	if link != nil && runtime.GOOS == "linux" {
		if l, ok := led.Find(led.Dir, sentinel.LEDPrefix); ok {
			r.LED = l
		}
	}
	// The stances it can run. A fixture runs none; neither does a system
	// whose radios this build can't drive yet (docs/13).
	if link != nil && runtime.GOOS == "linux" {
		key, err := ecdh.X25519().NewPrivateKey(id.SealKey)
		if err != nil {
			return fmt.Errorf("the identity's seal key: %w", err)
		}
		connect := &sentinel.ConnectStance{
			Log: log, SealKey: key, Route: netinfo.DefaultRoute, Settings: r.Settings, Asked: checkNow, Probing: probing,
			Reached: r.LastContact, Moved: r.Client.Moved,
			CtrlDir: sentinel.WPACtrlDir, LocalDir: *state,
		}
		r.Stances = map[wire.Stance]sentinel.StanceRunner{
			wire.StanceConnect:  connect,
			wire.StanceJoinLoop: &sentinel.JoinLoopStance{C: connect},
		}
		// Segmentation tries "the internet" as belfry itself (docs/04).
		r.Stances[wire.StanceSegmentation] = &sentinel.SegmentationStance{
			Log: log, Internet: net.JoinHostPort(base.Hostname(), cmp.Or(base.Port(), "443")),
		}
		if walk := openWiFi(log); walk != nil {
			defer walk.Close()
			r.Stances[wire.StanceWalkabout] = &sentinel.WalkaboutStance{Log: log, WiFi: walk, Route: netinfo.DefaultRoute}
		}
	}
	if u, why := selfUpdates(); u != nil {
		r.Updates = u
	} else {
		log.Info("this sentinel doesn't update itself", "why", why)
	}
	return r.Run(ctx)
}

// openWiFi opens a Wi-Fi reader, or says why it can't and returns nil.
// Each reader that scans gets its own nl80211 client, so a scan, which can
// take seconds, never holds up the link reader or a walkabout's samples.
func openWiFi(log *slog.Logger) wifi.Reader {
	radio, err := wifi.Open()
	if err != nil {
		log.Warn("Wi-Fi can't be read here", "err", err)
		return nil
	}
	return radio
}
