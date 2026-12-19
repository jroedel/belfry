package sentinel

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/wifi"
	"github.com/jroedel/belfry/foundation/wpactl"
)

// OSCtrlDirs are where an operating system's own wpa_supplicant keeps its
// control sockets: ctrl_interface=DIR=/var/run/wpa_supplicant on Raspberry
// Pi OS and Debian, /run/wpa_supplicant where /var/run isn't its link.
var OSCtrlDirs = []string{"/run/wpa_supplicant", "/var/run/wpa_supplicant"}

// JoinWatch is the passive stance's join phases (docs/04, R1): it attaches
// to the wpa_supplicant the operating system runs for each link radio and
// reports each join as it happens, with its phases' timings and the
// reason when one fails or ends.
//
// It only listens. But the control socket doesn't tell a listener from a
// client that reconfigures the supplicant: whoever may open it may do
// both. So `sentinel install` doesn't give the sentinel's user the
// socket's group (netdev on Raspberry Pi OS), and where it hasn't been
// given it by a person, JoinWatch says once in the journal that the join
// phases aren't read and why, rather than nothing (#78). Before this,
// nothing read the link radio's joins at all, and nothing said so.
//
// A radio whose supplicant has no control socket (NetworkManager's speaks
// D-Bus) is said once too. Stance radios are not followed here: their
// supplicant is the sentinel's own (WPACtrlDir), and a stance reports
// their joins.
type JoinWatch struct {
	Log *slog.Logger

	// Radios lists the Wi-Fi interfaces; Only limits them by name, as for
	// LinkWatch.
	Radios func() ([]string, error)
	Only   []string

	// CtrlDirs are where to look for the supplicant's control sockets, in
	// order (OSCtrlDirs); LocalDir is where this end's socket is made (the
	// state directory).
	CtrlDirs []string
	LocalDir string

	// Listen attaches to one interface's supplicant: wpactl.Listen outside
	// tests.
	Listen func(ctx context.Context, ctrlDir, iface, localDir string) (JoinEvents, error)

	// Retry is how often an interface not being followed is tried again
	// (a minute): its supplicant may start, or restart, later.
	Retry time.Duration

	mu        sync.Mutex
	following map[string]bool
	said      map[string]bool
}

// JoinEvents is one interface's supplicant's events.
type JoinEvents interface {
	Next(ctx context.Context) (wpactl.Event, error)
	Close() error
}

func (w *JoinWatch) Name() string { return "joins" }

func (w *JoinWatch) defaults() {
	if w.Retry <= 0 {
		w.Retry = time.Minute
	}
	if w.CtrlDirs == nil {
		w.CtrlDirs = OSCtrlDirs
	}
	if w.Listen == nil {
		w.Listen = func(ctx context.Context, ctrlDir, iface, localDir string) (JoinEvents, error) {
			return wpactl.Listen(ctx, ctrlDir, iface, localDir)
		}
	}
	w.following, w.said = map[string]bool{}, map[string]bool{}
}

// Run follows each link radio's joins until ctx ends.
func (w *JoinWatch) Run(ctx context.Context, emit func(wire.Item)) error {
	w.defaults()
	if w.Radios == nil {
		return nil
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		radios, err := w.Radios()
		if err != nil {
			w.sayOnce("radios", slog.LevelWarn, "the Wi-Fi interfaces can't be listed; joins aren't followed", "err", err)
		}
		for _, iface := range radios {
			if len(w.Only) > 0 && !slices.Contains(w.Only, iface) {
				continue
			}
			w.mu.Lock()
			busy := w.following[iface]
			w.mu.Unlock()
			if busy {
				continue
			}
			events, ok := w.open(ctx, iface)
			if !ok {
				continue
			}
			w.mu.Lock()
			w.following[iface] = true
			w.mu.Unlock()
			wg.Go(func() {
				defer func() {
					events.Close()
					w.mu.Lock()
					delete(w.following, iface)
					w.mu.Unlock()
				}()
				w.follow(ctx, iface, events, emit)
			})
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(w.Retry):
		}
	}
}

// open attaches to iface's supplicant, or says once why it can't.
func (w *JoinWatch) open(ctx context.Context, iface string) (JoinEvents, bool) {
	dir := ""
	for _, d := range w.CtrlDirs {
		if _, err := os.Stat(filepath.Join(d, iface)); err == nil {
			dir = d
			break
		}
	}
	if dir == "" {
		w.sayOnce("nosocket:"+iface, slog.LevelInfo, "joins on "+iface+" aren't followed: no wpa_supplicant control socket for it in "+
			strings.Join(w.CtrlDirs, " or "))
		return nil, false
	}
	events, err := w.Listen(ctx, dir, iface, w.LocalDir)
	switch {
	case errors.Is(err, fs.ErrPermission):
		w.sayOnce("denied:"+iface, slog.LevelWarn, "joins on "+iface+" aren't followed: this user may not open "+
			filepath.Join(dir, iface)+". Opening it would also let the sentinel reconfigure the system's Wi-Fi, so it isn't "+
			"given that by default; to follow joins, add the sentinel user to the socket's group (sudo usermod -aG netdev "+
			"sentinel) and restart the sentinel", "err", err)
		return nil, false
	case err != nil:
		w.sayOnce("failed:"+iface, slog.LevelWarn, "joins on "+iface+" aren't followed: its wpa_supplicant can't be reached", "err", err)
		return nil, false
	}
	w.Log.Info("following joins", "iface", iface, "ctrl", filepath.Join(dir, iface))
	return events, true
}

// follow reports iface's joins until its supplicant goes away or ctx ends.
func (w *JoinWatch) follow(ctx context.Context, iface string, events JoinEvents, emit func(wire.Item)) {
	j := &passiveJoin{iface: iface, emit: emit}
	for {
		ev, err := events.Next(ctx)
		if err != nil {
			if ctx.Err() == nil {
				w.Log.Warn("stopped following joins; trying again in a minute", "iface", iface, "err", err)
			}
			return
		}
		// A supplicant that stops forgets who was attached; the next
		// retry attaches to the one that starts.
		if strings.HasPrefix(ev.Text, "CTRL-EVENT-TERMINATING") {
			w.Log.Info("wpa_supplicant stopped; joins are followed again when it is back", "iface", iface)
			return
		}
		j.heard(ev)
	}
}

func (w *JoinWatch) sayOnce(key string, level slog.Level, msg string, args ...any) {
	w.mu.Lock()
	seen := w.said[key]
	w.said[key] = true
	w.mu.Unlock()
	if !seen {
		w.Log.Log(context.Background(), level, msg, args...)
	}
}

// passiveJoin follows the joins of a supplicant that isn't the sentinel's:
// the phases up to the key handshake, as a connect's joining does, but no
// address or first traffic, which are the system's.
type passiveJoin struct {
	iface string
	emit  func(wire.Item)

	attempted                            bool
	start, authAt, assocAt, associatedAt time.Time
	connectedAt                          time.Time
}

func (j *passiveJoin) event(typ string, body map[string]any) {
	b, _ := json.Marshal(body)
	j.emit(wire.Item{Kind: wire.KindEvent.String(), Type: typ, Iface: j.iface, Body: b})
}

func (j *passiveJoin) phase(name string, since, now time.Time) {
	if since.IsZero() {
		since = j.start
	}
	j.event("join.phase", map[string]any{"phase": name, "ms": now.Sub(since).Milliseconds(), "status": "ok"})
}

// attempt starts an attempt at the first event of one.
func (j *passiveJoin) attempt(ev wpactl.Event, now time.Time) {
	if j.attempted {
		return
	}
	j.attempted, j.start = true, now
	j.event("join.attempt", map[string]any{"bssid": ev.BSSID, "band": wifi.Band(ev.FreqMHz)})
}

func (j *passiveJoin) failed(phase, reason string, now time.Time) {
	j.event("join.failed", map[string]any{"phase": phase, "reason": reason, "after_ms": now.Sub(j.start).Milliseconds()})
	j.attempted, j.authAt, j.assocAt, j.associatedAt = false, time.Time{}, time.Time{}, time.Time{}
}

func (j *passiveJoin) heard(ev wpactl.Event) {
	now := ev.At
	if now.IsZero() {
		now = time.Now()
	}
	switch ev.Kind {
	case wpactl.Authenticating:
		j.attempt(ev, now)
		j.authAt = now
	case wpactl.Associating:
		j.attempt(ev, now)
		if !j.authAt.IsZero() {
			j.phase("auth", j.authAt, now)
		}
		j.assocAt = now
	case wpactl.Associated:
		j.attempt(ev, now)
		j.phase("assoc", j.assocAt, now)
		j.associatedAt = now
	case wpactl.Connected:
		j.attempt(ev, now)
		j.phase("handshake", j.associatedAt, now)
		j.connectedAt = now
		j.attempted, j.authAt, j.assocAt, j.associatedAt = false, time.Time{}, time.Time{}, time.Time{}
	case wpactl.AuthRejected:
		j.failed("auth", "status "+strconv.Itoa(ev.Status), now)
	case wpactl.AssocRejected:
		j.failed("assoc", "status "+strconv.Itoa(ev.Status), now)
	case wpactl.TempDisabled:
		j.failed("handshake", ev.Reason, now)
	case wpactl.NotFound:
		// A disconnected supplicant says this after every scan that
		// doesn't find its network, every few seconds: news only when it
		// ends an attempt.
		if j.attempted {
			j.failed("auth", "network not found", now)
		}
	case wpactl.Disconnected:
		switch {
		case !j.connectedAt.IsZero():
			j.event("join.disconnected", map[string]any{
				"bssid": ev.BSSID, "reason": ev.Reason, "after_ms": now.Sub(j.connectedAt).Milliseconds(),
				"phase": "post_handshake", "locally_generated": ev.Locally,
			})
			j.connectedAt = time.Time{}
		case j.attempted:
			j.failed("handshake", "reason "+ev.Reason, now)
		}
	}
}
