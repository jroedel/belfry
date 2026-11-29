// Package wpactl speaks to a running wpa_supplicant over its control
// socket: it asks it to join a network, and hears what happens while it
// does (wpa_supplicant's README-control-interface describes the protocol).
//
// The socket is a Unix datagram socket, ctrl_interface/<interface>. A
// client binds a socket of its own, so the supplicant has somewhere to
// answer, and sends one command per datagram. A client that sends ATTACH
// is sent every event from then on, as "<priority>text" datagrams. This
// package keeps those apart: a Conn for commands, and Events for a second,
// attached socket.
//
// wpactl knows wpa_supplicant, not belfry: what a join means is the
// caller's.
package wpactl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Timeout is how long a command waits for its answer when its context has
// no deadline.
const Timeout = 5 * time.Second

// ErrRefused is a command the supplicant answered FAIL or UNKNOWN COMMAND.
var ErrRefused = errors.New("wpa_supplicant refused the command")

// socket is one bound datagram socket to the supplicant.
type socket struct {
	conn  *net.UnixConn
	local string
}

// dial binds a socket in localDir and connects it to the supplicant's
// control socket for iface in ctrlDir.
func dial(ctrlDir, iface, localDir string) (*socket, error) {
	var tag [6]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return nil, err
	}
	local := filepath.Join(localDir, "wpactl-"+hex.EncodeToString(tag[:]))
	conn, err := net.DialUnix("unixgram",
		&net.UnixAddr{Name: local, Net: "unixgram"},
		&net.UnixAddr{Name: filepath.Join(ctrlDir, iface), Net: "unixgram"})
	if err != nil {
		return nil, fmt.Errorf("reaching wpa_supplicant for %s in %s: %w", iface, ctrlDir, err)
	}
	// The supplicant, running as root, answers to this path; the socket
	// itself is only ever this process's.
	return &socket{conn: conn, local: local}, nil
}

func (s *socket) close() error {
	err := s.conn.Close()
	os.Remove(s.local)
	return err
}

// Conn sends commands to one interface's supplicant.
type Conn struct {
	mu sync.Mutex
	s  *socket
}

// Dial connects to the supplicant of iface, whose control sockets are in
// ctrlDir; this end's socket is made in localDir.
func Dial(ctrlDir, iface, localDir string) (*Conn, error) {
	s, err := dial(ctrlDir, iface, localDir)
	if err != nil {
		return nil, err
	}
	return &Conn{s: s}, nil
}

// Close closes the connection.
func (c *Conn) Close() error { return c.s.close() }

// Request sends cmd and returns the answer, without its trailing newline.
// FAIL and UNKNOWN COMMAND are ErrRefused.
func (c *Conn) Request(ctx context.Context, cmd string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(Timeout)
	}
	c.s.conn.SetDeadline(deadline)

	if _, err := c.s.conn.Write([]byte(cmd)); err != nil {
		return "", fmt.Errorf("sending %s: %w", verb(cmd), err)
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.s.conn.Read(buf)
		if err != nil {
			return "", fmt.Errorf("waiting for the answer to %s: %w", verb(cmd), err)
		}
		answer := strings.TrimRight(string(buf[:n]), "\n")
		if strings.HasPrefix(answer, "<") {
			// An event, on a socket that isn't attached: one left over
			// from before. Not the answer.
			continue
		}
		if answer == "FAIL" || answer == "UNKNOWN COMMAND" {
			return answer, fmt.Errorf("%w: %s answered %s", ErrRefused, verb(cmd), answer)
		}
		return answer, nil
	}
}

// verb is a command's first word, for an error: a SET_NETWORK can carry a
// password, which must not reach a log.
func verb(cmd string) string {
	w, _, _ := strings.Cut(cmd, " ")
	return w
}

// Network is a network to join.
type Network struct {
	SSID string

	// Password is the passphrase: a WPA2 PSK's or a WPA3 SAE password.
	// Empty for an open or OWE network.
	Password string

	// KeyMgmt is wpa_supplicant's key_mgmt: "WPA-PSK", "SAE", "FT-PSK",
	// "FT-SAE", "NONE", "OWE", "WPA-EAP" and so on.
	KeyMgmt []string

	// PMF is ieee80211w: 0 off, 1 optional, 2 required.
	PMF int

	// BSSIDs limits the join to these access points; none means any.
	BSSIDs []string

	// Freqs limits it to these frequencies, in MHz, which is how a band
	// is chosen; none means any.
	Freqs []int

	// RandomMAC joins with a random MAC address rather than the radio's.
	RandomMAC bool

	// Hidden makes the supplicant ask for the network by name, as it must
	// for one that doesn't announce its name.
	Hidden bool
}

// Join makes n the only network the supplicant knows, and selects it: it
// starts joining at once. It returns n's network id.
func (c *Conn) Join(ctx context.Context, n Network) (int, error) {
	if strings.ContainsAny(n.Password, "\x00\r\n") {
		return 0, errors.New("a password can't hold a line break or a NUL")
	}
	if _, err := c.Request(ctx, "REMOVE_NETWORK all"); err != nil {
		return 0, err
	}
	ans, err := c.Request(ctx, "ADD_NETWORK")
	if err != nil {
		return 0, err
	}
	id, err := strconv.Atoi(ans)
	if err != nil {
		return 0, fmt.Errorf("ADD_NETWORK answered %q", ans)
	}

	// The name as hex, which needs no quoting whatever bytes it holds.
	set := []string{"ssid " + hex.EncodeToString([]byte(n.SSID))}
	if len(n.KeyMgmt) > 0 {
		set = append(set, "key_mgmt "+strings.Join(n.KeyMgmt, " "))
	}
	if n.Password != "" {
		// A quoted string runs to the last quote, so quotes inside it are
		// its own. Both are set: WPA-PSK reads psk, SAE sae_password.
		set = append(set, `psk "`+n.Password+`"`, `sae_password "`+n.Password+`"`)
	}
	set = append(set, "ieee80211w "+strconv.Itoa(n.PMF))
	if len(n.BSSIDs) > 0 {
		set = append(set, "bssid_accept "+strings.Join(n.BSSIDs, " "))
	}
	if len(n.Freqs) > 0 {
		fs := make([]string, len(n.Freqs))
		for i, f := range n.Freqs {
			fs[i] = strconv.Itoa(f)
		}
		set = append(set, "freq_list "+strings.Join(fs, " "))
	}
	if n.RandomMAC {
		set = append(set, "mac_addr 1")
	}
	if n.Hidden {
		set = append(set, "scan_ssid 1")
	}
	for _, s := range set {
		if _, err := c.Request(ctx, "SET_NETWORK "+strconv.Itoa(id)+" "+s); err != nil {
			return 0, err
		}
	}

	if _, err := c.Request(ctx, "SELECT_NETWORK "+strconv.Itoa(id)); err != nil {
		return 0, err
	}
	return id, nil
}

// Leave disconnects and forgets every network, which leaves the radio
// joined to nothing.
func (c *Conn) Leave(ctx context.Context) error {
	if _, err := c.Request(ctx, "DISCONNECT"); err != nil {
		return err
	}
	_, err := c.Request(ctx, "REMOVE_NETWORK all")
	return err
}

// Events hears what one interface's supplicant does.
type Events struct {
	s *socket
}

// Listen attaches to the supplicant of iface, so that it sends its events.
func Listen(ctx context.Context, ctrlDir, iface, localDir string) (*Events, error) {
	s, err := dial(ctrlDir, iface, localDir)
	if err != nil {
		return nil, err
	}
	c := &Conn{s: s}
	if ans, err := c.Request(ctx, "ATTACH"); err != nil || ans != "OK" {
		s.close()
		return nil, fmt.Errorf("attaching to wpa_supplicant: %q, %v", ans, err)
	}
	return &Events{s: s}, nil
}

// Next waits for the next event until ctx ends.
func (e *Events) Next(ctx context.Context) (Event, error) {
	buf := make([]byte, 4096)
	for {
		// Wake now and then to notice ctx, since a read can't wait on it.
		e.s.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := e.s.conn.Read(buf)
		switch {
		case ctx.Err() != nil:
			return Event{}, ctx.Err()
		case errors.Is(err, os.ErrDeadlineExceeded):
			continue
		case err != nil:
			return Event{}, err
		}
		if ev, ok := ParseEvent(string(buf[:n])); ok {
			ev.At = time.Now()
			return ev, nil
		}
	}
}

// Close detaches and closes.
func (e *Events) Close() error {
	e.s.conn.SetDeadline(time.Now().Add(time.Second))
	e.s.conn.Write([]byte("DETACH"))
	return e.s.close()
}
