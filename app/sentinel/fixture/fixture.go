// Package fixture is the sentinel's fixture mode (docs/11, "Testing without a
// site"): it replays invented link, scan, log and event items from a file
// instead of reading real interfaces, so development and CI exercise
// everything up to belfry with no radios and no network to point at.
//
// The file is JSON lines. Each line is an item as the protocol carries it,
// without seq or at, plus after_ms, how long to wait after the line before
// it:
//
//	{"after_ms": 1000, "item": {"kind": "event", "iface": "wlan0", "type": "join.ok"}}
//
// The sentinel stamps each item with the time it is replayed. The file is
// replayed from the top when it ends, unless Once is set.
package fixture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// Line is one line of a fixture file.
type Line struct {
	AfterMS int64     `json:"after_ms"`
	Item    wire.Item `json:"item"`
}

// Source replays a fixture file.
type Source struct {
	lines []Line
	path  string

	// Once stops after one pass instead of starting again.
	Once bool

	// Speed divides every wait, so a test can replay a minute in a moment.
	// Zero means 1.
	Speed float64
}

// Load reads a fixture file.
func Load(path string) (*Source, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	s := &Source{path: path}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)

	for n := 1; sc.Scan(); n++ {
		text := bytes.TrimSpace(sc.Bytes())
		if len(text) == 0 || text[0] == '#' {
			continue
		}

		var l Line
		if err := json.Unmarshal(text, &l); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		if _, ok := l.Item.KindOf(); !ok {
			return nil, fmt.Errorf("%s:%d: %q is not an item kind", path, n, l.Item.Kind)
		}
		s.lines = append(s.lines, l)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(s.lines) == 0 {
		return nil, fmt.Errorf("%s holds no items", path)
	}

	return s, nil
}

// Name names the source in the log.
func (s *Source) Name() string { return "fixture " + s.path }

// Run replays the file until ctx ends, or once through with Once.
func (s *Source) Run(ctx context.Context, emit func(wire.Item)) error {
	speed := s.Speed
	if speed <= 0 {
		speed = 1
	}

	for {
		for _, l := range s.lines {
			item := l.Item
			item.Seq, item.At = 0, time.Time{}
			emit(item)

			wait := time.Duration(float64(time.Duration(l.AfterMS)*time.Millisecond) / speed)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
		}

		if s.Once {
			<-ctx.Done()
			return nil
		}
	}
}
