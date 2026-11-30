package sentinelbus

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/sitebus"
)

// How long a sentinel may be quiet before belfry calls it silent, then
// offline (docs/07: sentinel.silent at 2 minutes, sentinel.offline at 5).
const (
	silentAfter  = 2 * time.Minute
	offlineAfter = 5 * time.Minute
)

// Status is how a sentinel is reporting, from when belfry last heard it.
type Status string

const (
	StatusNew       Status = "not heard from yet"
	StatusReporting Status = "reporting"
	StatusSilent    Status = "silent"
	StatusOffline   Status = "offline"
)

// Status is how s is reporting at now.
func (s Sentinel) Status(now time.Time) Status {
	quiet := now.Sub(s.LastSeenAt)

	switch {
	case s.LastSeenAt.IsZero():
		return StatusNew
	case quiet >= offlineAfter:
		return StatusOffline
	case quiet >= silentAfter:
		return StatusSilent
	}
	return StatusReporting
}

// HasLED reports whether the sentinel's hardware shows its state on an
// LED: Linux boxes do where they have one (docs/04, "The LED"); Windows
// ones never (docs/13).
func (s Sentinel) HasLED() bool {
	return s.Profile != ProfileWindowsDedicated && s.Profile != ProfileWindowsShared && s.OS != "windows"
}

// LED is what the sentinel's LED shows at now, as belfry can tell from its
// last batch, in words for a person; "" when it has none, or hasn't
// reported yet. The sentinel lights it from the same things (its stance,
// and whether belfry answers), so they agree but for the minute between
// batches.
func (s Sentinel) LED(now time.Time) string {
	switch {
	case !s.HasLED() || s.LastSeenAt.IsZero():
		return ""
	case s.Status(now) == StatusOffline:
		return "red, if it is running: belfry hasn't heard from it for 5 minutes, so it can't reach belfry either"
	case s.ReportedStance == nil:
		return "steady green: passive, and reaching belfry"
	case s.ReportedStance.Until.Sub(now) <= time.Minute:
		return "amber, blinking fast: its " + s.ReportedStance.Stance.String() + " stance ends within a minute"
	}
	return "amber, blinking slowly: running a " + s.ReportedStance.Stance.String() + " stance"
}

// Link is what one interface was last attached to.
type Link struct {
	SentinelID uuid.UUID
	Iface      string
	At         time.Time
	State      jsontext.Value
}

// Port is one minute of what a wired interface heard on its port
// (wire.PortHeard, as sent).
type Port struct {
	SentinelID uuid.UUID
	Iface      string
	At         time.Time
	Heard      jsontext.Value
}

// Scan is one scan's access points.
type Scan struct {
	Iface string
	At    time.Time
	APs   jsontext.Value
}

// Event is one event a sentinel reported.
type Event struct {
	SentinelID uuid.UUID
	At         time.Time
	Iface      string
	Target     string
	Type       string
	Body       jsontext.Value

	// Episode groups it with the events that continue or end it
	// (health.go); "" for one that stands alone, and in a sentinel's
	// report, which doesn't read it.
	Episode string
}

// LogLine is one line from a sentinel's own logs.
type LogLine struct {
	SentinelID uuid.UUID
	At         time.Time
	Source     string
	Line       string
}

// Metric is the newest one-minute summary of one metric on one interface.
type Metric struct {
	SentinelID uuid.UUID
	At         time.Time
	Iface      string
	Target     string
	Metric     string
	Stance     string
	N          int
	Min        float64
	Max        float64
	Mean       float64
	Last       float64
}

// Report is what a sentinel's page shows: what it reported most recently.
// Everything in it is observed data: text the sentinel sent, which a page
// shows escaped and MCP will mark as observed (docs/12).
type Report struct {
	Links []Link
	// Ports is each wired interface's newest minute of port listen.
	Ports   []Port
	Scan    Scan // zero when there is none
	Metrics []Metric
	Events  []Event
	Logs    []LogLine
}

// How far back a sentinel's page looks.
const (
	reportWindow = 7 * 24 * time.Hour
	reportRows   = 50
)

// Sentinel reads one of a site's sentinels. A retired one is still found,
// so its page and history stay readable.
func (b *Business) Sentinel(ctx context.Context, a sitebus.Access, siteID, sentinelID uuid.UUID) (Sentinel, error) {
	if !a.CanView(siteID) {
		return Sentinel{}, sitebus.ErrNotFound
	}

	s, err := b.storer.SentinelByID(ctx, sentinelID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && s.SiteID != siteID):
		return Sentinel{}, sitebus.ErrNotFound
	case err != nil:
		return Sentinel{}, fmt.Errorf("reading a sentinel: %w", err)
	}
	return s, nil
}

// Report reads what s reported most recently.
func (b *Business) Report(ctx context.Context, now time.Time, s Sentinel) (Report, error) {
	since := now.Add(-reportWindow)

	r, err := b.storer.Report(ctx, s.ID, since, reportRows)
	if err != nil {
		return Report{}, fmt.Errorf("reading %s's reports: %w", s.Name, err)
	}
	return r, nil
}
