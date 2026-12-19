package sentinel

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jroedel/belfry/foundation/wpactl"
)

// fakeEvents plays a supplicant's events, then waits for ctx.
type fakeEvents struct {
	evs []wpactl.Event
}

func (f *fakeEvents) Next(ctx context.Context) (wpactl.Event, error) {
	if len(f.evs) == 0 {
		<-ctx.Done()
		return wpactl.Event{}, ctx.Err()
	}
	ev := f.evs[0]
	f.evs = f.evs[1:]
	return ev, nil
}
func (f *fakeEvents) Close() error { return nil }

// syncBuffer is a log both the watch and the test touch.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func ctrlDir(t *testing.T, ifaces ...string) string {
	dir := t.TempDir()
	for _, i := range ifaces {
		if err := os.WriteFile(filepath.Join(dir, i), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A link radio's joins are followed from its supplicant: each phase, a
// rejection, and a disconnection with its reason. The supplicant's "not
// found" after every idle scan isn't news.
func TestJoinsAreFollowedOnALinkRadio(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	play := &fakeEvents{evs: []wpactl.Event{
		{Kind: wpactl.NotFound, At: at(0)},
		{Kind: wpactl.Authenticating, BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, At: at(1000)},
		{Kind: wpactl.Associating, BSSID: "00:00:5e:00:53:1a", FreqMHz: 5180, At: at(1020)},
		{Kind: wpactl.Associated, BSSID: "00:00:5e:00:53:1a", At: at(1050)},
		{Kind: wpactl.Connected, BSSID: "00:00:5e:00:53:1a", At: at(1110)},
		{Kind: wpactl.Disconnected, BSSID: "00:00:5e:00:53:1a", Reason: "4", At: at(61110)},
		{Kind: wpactl.Authenticating, BSSID: "00:00:5e:00:53:1b", FreqMHz: 2437, At: at(62000)},
		{Kind: wpactl.AuthRejected, BSSID: "00:00:5e:00:53:1b", Status: 17, At: at(62030)},
	}}

	var c collector
	w := &JoinWatch{
		Log:      slog.New(slog.DiscardHandler),
		Radios:   func() ([]string, error) { return []string{"wlan0"}, nil },
		CtrlDirs: []string{ctrlDir(t, "wlan0")},
		Listen: func(context.Context, string, string, string) (JoinEvents, error) {
			return play, nil
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, c.emit) }()
	waitFor(t, "the rejection", func() bool { return len(c.find("event", "join.failed", "")) == 1 })
	cancel()
	<-done

	var got []string
	c.mu.Lock()
	for _, it := range c.items {
		var body map[string]any
		json.Unmarshal(it.Body, &body)
		got = append(got, fmt.Sprintf("%s %s %v %v %v", it.Iface, it.Type, body["phase"], body["ms"], body["reason"]))
	}
	c.mu.Unlock()
	want := []string{
		"wlan0 join.attempt <nil> <nil> <nil>",
		"wlan0 join.phase auth 20 <nil>",
		"wlan0 join.phase assoc 30 <nil>",
		"wlan0 join.phase handshake 60 <nil>",
		"wlan0 join.disconnected post_handshake <nil> 4",
		"wlan0 join.attempt <nil> <nil> <nil>",
		"wlan0 join.failed auth <nil> status 17",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A socket this user may not open is said once, with what to do; one that
// isn't there is said once too, more quietly. Nothing is faked (#78).
func TestJoinsThatCantBeFollowedAreSaidOnce(t *testing.T) {
	var log syncBuffer
	var tries atomic.Int32
	w := &JoinWatch{
		Log:      slog.New(slog.NewTextHandler(&log, nil)),
		Radios:   func() ([]string, error) { return []string{"wlan0", "wlan1"}, nil },
		CtrlDirs: []string{ctrlDir(t, "wlan0")},
		Listen: func(context.Context, string, string, string) (JoinEvents, error) {
			tries.Add(1)
			return nil, fmt.Errorf("reaching wpa_supplicant: %w", fs.ErrPermission)
		},
		Retry: time.Millisecond,
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	var c collector
	go func() { done <- w.Run(ctx, c.emit) }()
	waitFor(t, "a few tries", func() bool { return tries.Load() >= 3 })
	cancel()
	<-done

	out := log.String()
	if n := strings.Count(out, "joins on wlan0 aren't followed: this user may not open"); n != 1 || !strings.Contains(out, "usermod -aG netdev sentinel") {
		t.Errorf("the permission was said %d times; want once, with what to do:\n%s", n, out)
	}
	if n := strings.Count(out, "joins on wlan1 aren't followed: no wpa_supplicant control socket"); n != 1 {
		t.Errorf("the missing socket was said %d times; want once:\n%s", n, out)
	}
	if len(c.items) != 0 {
		t.Errorf("sent %d items; want none", len(c.items))
	}
}
