// wpa_supplicant and its Unix datagram sockets are Unix only; Windows has
// neither (docs/13).

//go:build !windows

package wpactl_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/foundation/wpactl"
)

// supplicant is a fake wpa_supplicant: it answers commands, and once a
// network is selected sends a join's events to whoever attached.
type supplicant struct {
	conn     *net.UnixConn
	mu       sync.Mutex
	set      []string
	attached *net.UnixAddr
	events   []string
}

// shortDir is a folder whose paths fit a Unix socket's 108 bytes, which a
// test's own TempDir may not.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wpa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func newSupplicant(t *testing.T, dir string, events ...string) *supplicant {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "wlan0"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	s := &supplicant{conn: conn, events: events}
	t.Cleanup(func() { conn.Close() })
	go s.serve()
	return s
}

func (s *supplicant) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := s.conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		cmd := string(buf[:n])
		answer := "OK"
		s.mu.Lock()
		switch {
		case cmd == "ATTACH":
			s.attached = from
		case cmd == "ADD_NETWORK":
			answer = "0"
		case strings.HasPrefix(cmd, "SET_NETWORK "):
			s.set = append(s.set, strings.TrimPrefix(cmd, "SET_NETWORK 0 "))
		case cmd == "SELECT_NETWORK 0":
			for _, ev := range s.events {
				if s.attached != nil {
					s.conn.WriteToUnix([]byte(ev), s.attached)
				}
			}
		case cmd == "REMOVE_NETWORK all", cmd == "DISCONNECT", cmd == "DETACH":
		case cmd == "SET_NETWORK 9 x":
			answer = "FAIL"
		default:
			answer = "UNKNOWN COMMAND"
		}
		s.mu.Unlock()
		s.conn.WriteToUnix([]byte(answer+"\n"), from)
	}
}

// A join sets the network up, selects it, and its events are heard in
// order, read into what each says.
func TestAJoinIsSetUpAndHeard(t *testing.T) {
	dir := shortDir(t)
	sup := newSupplicant(t, dir,
		"<3>SME: Trying to authenticate with 00:00:5e:00:53:1a (SSID='a-hall' freq=5180 MHz)",
		"<3>Trying to associate with 00:00:5e:00:53:1a (SSID='a-hall' freq=5180 MHz)",
		"<3>Associated with 00:00:5e:00:53:1a",
		"<3>CTRL-EVENT-CONNECTED - Connection to 00:00:5e:00:53:1a completed [id=0 id_str=]",
		"<3>CTRL-EVENT-DISCONNECTED bssid=00:00:5e:00:53:1a reason=3 locally_generated=1",
		"<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid=\"a-hall\" auth_failures=1 duration=10 reason=WRONG_KEY",
		"<3>CTRL-EVENT-ASSOC-REJECT bssid=00:00:5e:00:53:1a status_code=17",
		"<3>CTRL-EVENT-SCAN-STARTED ",
	)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	events, err := wpactl.Listen(ctx, dir, "wlan0", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	conn, err := wpactl.Dial(dir, "wlan0", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	id, err := conn.Join(ctx, wpactl.Network{
		SSID: "a-hall", Password: `pass "with" quotes`, KeyMgmt: []string{"SAE", "FT-SAE"}, PMF: 2,
		BSSIDs: []string{"00:00:5e:00:53:1a"}, Freqs: []int{5180, 5200}, RandomMAC: true,
	})
	if err != nil || id != 0 {
		t.Fatalf("Join = %d, %v", id, err)
	}
	sup.mu.Lock()
	set := slices.Clone(sup.set)
	sup.mu.Unlock()
	for _, want := range []string{
		"ssid 612d68616c6c", "key_mgmt SAE FT-SAE", `psk "pass "with" quotes"`, `sae_password "pass "with" quotes"`,
		"ieee80211w 2", "bssid_accept 00:00:5e:00:53:1a", "freq_list 5180 5200", "mac_addr 1",
	} {
		if !slices.Contains(set, want) {
			t.Errorf("the network wasn't set with %q: %q", want, set)
		}
	}

	var got []wpactl.Event
	for range 8 {
		ev, err := events.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ev)
	}
	kinds := []wpactl.Kind{wpactl.Authenticating, wpactl.Associating, wpactl.Associated, wpactl.Connected,
		wpactl.Disconnected, wpactl.TempDisabled, wpactl.AssocRejected, wpactl.Other}
	for i, k := range kinds {
		if got[i].Kind != k {
			t.Errorf("event %d (%q) is kind %d; want %d", i, got[i].Text, got[i].Kind, k)
		}
	}
	if got[0].BSSID != "00:00:5e:00:53:1a" || got[3].BSSID != "00:00:5e:00:53:1a" || got[0].FreqMHz != 5180 || got[1].FreqMHz != 5180 {
		t.Errorf("BSSIDs = %q, %q", got[0].BSSID, got[3].BSSID)
	}
	if got[4].Reason != "3" || !got[4].Locally || got[5].Reason != "WRONG_KEY" || got[6].Status != 17 {
		t.Errorf("reasons = %+v, %+v, %+v", got[4], got[5], got[6])
	}

	if err := conn.Leave(ctx); err != nil {
		t.Errorf("Leave = %v", err)
	}
	if _, err := conn.Request(ctx, "BOGUS"); err == nil {
		t.Error("an unknown command was answered")
	}
	if _, err := conn.Join(ctx, wpactl.Network{SSID: "a-hall", Password: "two\nlines"}); err == nil {
		t.Error("a password with a line break was sent")
	}
}

func TestListenEndsWithItsContext(t *testing.T) {
	dir := shortDir(t)
	newSupplicant(t, dir)
	events, err := wpactl.Listen(t.Context(), dir, "wlan0", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := events.Next(ctx); err == nil {
		t.Error("Next returned an event nobody sent")
	}
}
