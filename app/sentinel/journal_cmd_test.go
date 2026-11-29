// A shell script stands in for journalctl, so not on Windows.

//go:build !windows

package sentinel

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// The reader runs journalctl with the matches, and turns what it prints into
// items.
func TestTheJournalIsFollowed(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "journalctl")
	body := "#!/bin/sh\n" +
		`printf '%s\n' "$@" > '` + argsFile + "'\n" +
		`echo '{"MESSAGE":"wlan0: link up","_TRANSPORT":"kernel"}'` + "\n" +
		`echo '{"MESSAGE":"EXT4-fs mounted","_TRANSPORT":"kernel"}'` + "\n" +
		"exec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &JournalWatch{Log: slog.New(slog.DiscardHandler), Command: script}

	var (
		mu  sync.Mutex
		got []wire.Item
	)
	done := make(chan struct{})
	go func() {
		w.Run(ctx, func(it wire.Item) { mu.Lock(); got = append(got, it); mu.Unlock() })
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	if len(got) != 1 || got[0].Line != "wlan0: link up" {
		t.Errorf("items = %+v; want the network line alone", got)
	}
	args, _ := os.ReadFile(argsFile)
	for _, want := range []string{"--follow", "--output=json", "_TRANSPORT=kernel", "_SYSTEMD_UNIT=wpa_supplicant.service"} {
		if !slices.Contains(strings.Fields(string(args)), want) {
			t.Errorf("journalctl wasn't asked for %s: %q", want, args)
		}
	}
}

func TestNoJournalctlIsSaidOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	w := &JournalWatch{Log: slog.New(slog.DiscardHandler), Command: filepath.Join(t.TempDir(), "none")}
	if err := w.Run(ctx, func(wire.Item) {}); err != nil {
		t.Errorf("run = %v", err)
	}
	if !w.missing {
		t.Error("a missing journalctl wasn't reported")
	}
}
