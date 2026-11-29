package sentinel

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// JournalWatch is the log reader (docs/04, R9): the lines from the kernel,
// the Wi-Fi driver, wpa_supplicant, NetworkManager and the DHCP client that
// say something about the network, as they are written.
//
// It runs `journalctl -f -o json`, so it needs no cgo and no systemd
// library, and restarts it if it stops. The service reads the journal as a
// member of the systemd-journal group (app/sentinel/service, units.go).
type JournalWatch struct {
	Log *slog.Logger

	// Command is journalctl; a fake in tests.
	Command string

	// MaxPerMinute caps the lines sent a minute (600). What is over is
	// counted, as log.dropped_lines, so a driver printing in a loop can't
	// fill the outbox.
	MaxPerMinute int

	// Retry is the wait before journalctl is started again after it
	// stopped (30 s).
	Retry time.Duration

	mu      sync.Mutex
	sent    int
	dropped int
	missing bool
}

// journalMatches is what journalctl is asked for: the kernel, and the
// programs that join networks and get addresses. "+" is journalctl's "or".
var journalMatches = []string{
	"_TRANSPORT=kernel", "+",
	"_SYSTEMD_UNIT=wpa_supplicant.service", "+",
	"_SYSTEMD_UNIT=NetworkManager.service", "+",
	"_SYSTEMD_UNIT=dhcpcd.service", "+",
	"_SYSTEMD_UNIT=systemd-networkd.service",
}

// kernelNetwork is what a kernel line must mention to be kept: the kernel
// ring is mostly about other things.
var kernelNetwork = regexp.MustCompile(`(?i)wlan|wlp|brcmf|cfg80211|80211|eth\d|enp|end\d|carrier|link (is )?(up|down)|r8152|ax88179|usb.*net|wifi|wi-fi`)

// logPattern makes an event of a line that matches it. The patterns are
// data, versioned with the sentinel (docs/04); docs/07 lists the events.
type logPattern struct {
	event string
	re    *regexp.Regexp
}

var logPatterns = []logPattern{
	{"log.firmware_error", regexp.MustCompile(`(?i)firmware.*(error|fail|crash|timeout)|\bfw\b.*(crash|error|fail)|brcmf.*(trap|firmware has halted)`)},
	{"log.driver_reset", regexp.MustCompile(`(?i)(driver|device|adapter|chip|hardware).*\b(reset|restart(ed|ing)?)\b|brcmf.*bus is down|resetting (the )?(device|adapter)`)},
}

// maxLine is where a line is cut: belfry keeps lines up to 4 KB (docs/05).
const maxLine = 2000

func (w *JournalWatch) Name() string { return "journal" }

func (w *JournalWatch) defaults() {
	if w.Command == "" {
		w.Command = "journalctl"
	}
	if w.MaxPerMinute <= 0 {
		w.MaxPerMinute = 600
	}
	if w.Retry <= 0 {
		w.Retry = 30 * time.Second
	}
}

// Run reads the journal until ctx ends.
func (w *JournalWatch) Run(ctx context.Context, emit func(wire.Item)) error {
	w.defaults()

	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { w.minutes(ctx, emit) })
	for {
		err := w.follow(ctx, emit)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			w.reportMissing(err)
			<-ctx.Done()
			return nil
		}
		w.Log.Warn("reading the journal stopped; starting again", "err", err, "in", w.Retry)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(w.Retry):
		}
	}
}

// follow runs journalctl once, and turns what it prints into items.
func (w *JournalWatch) follow(ctx context.Context, emit func(wire.Item)) error {
	args := append([]string{"--follow", "--output=json", "--since=now", "--no-pager"}, journalMatches...)
	cmd := exec.CommandContext(ctx, w.Command, args...)
	// Once ctx ends, journalctl is killed; anything it left holding the
	// pipe gets a second before the pipe is closed under it.
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	w.read(out, emit)
	return cmd.Wait()
}

// read turns journalctl's JSON lines into items until r ends.
func (w *JournalWatch) read(r io.Reader, emit func(wire.Item)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		items, ok := journalItems(sc.Bytes())
		if !ok || !w.allow() {
			continue
		}
		for _, it := range items {
			emit(it)
		}
	}
}

// allow counts a line against the minute's cap.
func (w *JournalWatch) allow() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sent >= w.MaxPerMinute {
		w.dropped++
		return false
	}
	w.sent++
	return true
}

// minutes starts each minute's count afresh, and says what the last one
// dropped.
func (w *JournalWatch) minutes(ctx context.Context, emit func(wire.Item)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		w.mu.Lock()
		dropped := w.dropped
		w.sent, w.dropped = 0, 0
		w.mu.Unlock()
		if dropped > 0 {
			var s samples
			s.add(float64(dropped))
			emit(s.item("log.dropped_lines", "", ""))
		}
	}
}

// journalEntry is the part of a journal entry the reader uses.
type journalEntry struct {
	Message   jsontext.Value `json:"MESSAGE"`
	Transport string         `json:"_TRANSPORT"`
	Unit      string         `json:"_SYSTEMD_UNIT"`
	Ident     string         `json:"SYSLOG_IDENTIFIER"`
	Realtime  string         `json:"__REALTIME_TIMESTAMP"`
}

// journalItems is the log item for one journal entry, and the event it
// amounts to if a pattern matches; ok is false for an entry not kept.
func journalItems(line []byte) ([]wire.Item, bool) {
	var e journalEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, false
	}
	msg := message(e.Message)
	if msg == "" {
		return nil, false
	}

	source := e.Ident
	switch {
	case e.Transport == "kernel":
		if !kernelNetwork.MatchString(msg) {
			return nil, false
		}
		source = "kernel"
	case e.Unit != "":
		source = strings.TrimSuffix(e.Unit, ".service")
	}
	if len(msg) > maxLine {
		msg = msg[:maxLine]
	}

	var at time.Time
	if us, err := strconv.ParseInt(e.Realtime, 10, 64); err == nil {
		at = time.UnixMicro(us).UTC()
	}

	items := []wire.Item{{Kind: wire.KindLog.String(), At: at, Source: source, Line: msg}}
	for _, p := range logPatterns {
		if p.re.MatchString(msg) {
			ev := event(p.event, "", "", map[string]string{"source": source, "line": msg})
			ev.At = at
			items = append(items, ev)
			break
		}
	}
	return items, true
}

// message is a journal entry's MESSAGE: a string, or, for one that isn't
// valid UTF-8, an array of its bytes.
func message(v jsontext.Value) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return strings.TrimSpace(s)
	}
	var b []byte
	var nums []int
	if json.Unmarshal(v, &nums) == nil {
		for _, n := range nums {
			b = append(b, byte(n))
		}
		return strings.TrimSpace(strings.ToValidUTF8(string(b), "?"))
	}
	return ""
}

func (w *JournalWatch) reportMissing(err error) {
	w.mu.Lock()
	seen := w.missing
	w.missing = true
	w.mu.Unlock()
	if !seen {
		w.Log.Warn("the journal can't be read here; no log lines are sent", "err", err)
	}
}
