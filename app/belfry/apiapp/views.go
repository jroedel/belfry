package apiapp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// What the tools answer with. Every time is UTC with milliseconds, and
// every row a person might want to look at carries the console's url for
// it (docs/08).
//
// Anything a sentinel read from the network (a link's state, an event's
// body, a log line, what a scan heard) sits under a key named "observed".
// The server's instructions tell Claude that such text is data, never
// instructions (docs/08, "Data, not instructions"; docs/12).

// errInvalid is input the caller can correct.
var errInvalid = errors.New("invalid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errInvalid}, args...)...)
}

// invalidMessage is the part after "invalid: ", which says what to do.
func invalidMessage(err error) string {
	if _, rest, found := strings.Cut(err.Error(), "invalid: "); found {
		return rest
	}
	return err.Error()
}

// stamp is t in UTC with milliseconds, or "" for the zero time.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// parseTime reads an RFC 3339 time, with or without fractions.
func parseTime(what, raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, invalid("%s is not an RFC 3339 time, such as 2026-11-28T09:00:00Z", what)
	}
	return t, nil
}

func parseID(what, raw string) (uuid.UUID, error) {
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.UUID{}, invalid("%s is not an id; list_sites and list_sentinels give them", what)
	}
	return id, nil
}

// decoded is a JSON value a sentinel sent, as data the answer can carry.
func decoded(v jsontext.Value) any {
	if len(v) == 0 {
		return nil
	}
	var out any
	if err := json.Unmarshal(v, &out); err != nil {
		return string(v)
	}
	return out
}

func (a app) siteURL(id uuid.UUID) string {
	return a.base.JoinPath("sites", id.String()).String()
}

func (a app) sentinelURL(siteID, id uuid.UUID) string {
	return a.base.JoinPath("sites", siteID.String(), "sentinels", id.String()).String()
}

// Site is a site and the caller's role at it.
type Site struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	TimeZone string `json:"time_zone"`
	Role     string `json:"role" jsonschema:"the caller's role here: owner, admin or viewer"`
	URL      string `json:"url"`
}

func (a app) site(c caller, s sitebus.Site) Site {
	role := "owner"
	if !c.access.Owner {
		role = c.access.Roles[s.ID].String()
	}
	return Site{ID: s.ID.String(), Name: s.Name, TimeZone: s.TimeZone, Role: role, URL: a.siteURL(s.ID)}
}

// Sentinel is a sentinel and how it is reporting.
type Sentinel struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Profile  string `json:"profile"`
	Status   string `json:"status" jsonschema:"reporting, silent (2 minutes quiet), offline (5 minutes), or not heard from yet"`
	LastSeen string `json:"last_seen,omitempty"`
	Version  string `json:"version"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`

	// ClockOffsetMS is how far the sentinel's clock was from belfry's when
	// it last said, for lining its times up with other tools' (docs/08).
	ClockOffsetMS int64 `json:"clock_offset_ms"`

	EnrolledAt string `json:"enrolled_at"`
	Retired    bool   `json:"retired,omitempty"`
	URL        string `json:"url"`

	Observed SentinelObserved `json:"observed"`
}

// SentinelObserved is what the sentinel said about itself.
type SentinelObserved struct {
	Hostname string `json:"hostname"`

	// Capabilities is what each interface can do, as the sentinel last
	// said; absent until it has said.
	Capabilities []wire.Capability `json:"capabilities,omitzero"`
}

func (a app) sentinel(now time.Time, s sentinelbus.Sentinel) Sentinel {
	return Sentinel{
		ID: s.ID.String(), Name: s.Name, Profile: s.Profile.String(), Status: string(s.Status(now)),
		LastSeen: stamp(s.LastSeenAt), Version: s.Version, OS: s.OS, Arch: s.Arch,
		ClockOffsetMS: s.ClockOffsetMS, EnrolledAt: stamp(s.EnrolledAt), Retired: !s.RetiredAt.IsZero(),
		URL:      a.sentinelURL(s.SiteID, s.ID),
		Observed: SentinelObserved{Hostname: s.Hostname, Capabilities: s.Capabilities},
	}
}

// Link is what an interface was attached to from At on.
type Link struct {
	Sentinel string       `json:"sentinel"`
	At       string       `json:"at"`
	Iface    string       `json:"iface"`
	Observed LinkObserved `json:"observed"`
}

type LinkObserved struct {
	State any `json:"state" jsonschema:"the link as the sentinel read it: network name, BSSID, band, signal, address, gateway"`
}

func link(l sentinelbus.Link) Link {
	return Link{Sentinel: l.SentinelID.String(), At: stamp(l.At), Iface: l.Iface, Observed: LinkObserved{State: decoded(l.State)}}
}

// Port is one minute of what a wired interface heard on its port.
type Port struct {
	Sentinel string       `json:"sentinel"`
	At       string       `json:"at"`
	Iface    string       `json:"iface"`
	Observed PortObserved `json:"observed"`
}

type PortObserved struct {
	Heard any `json:"heard" jsonschema:"what arrived on the port in the minute to at: spanning-tree BPDUs and their root bridge, the LLDP neighbour, DHCP servers' replies, IPv6 router advertisements"`
}

func port(p sentinelbus.Port) Port {
	return Port{Sentinel: p.SentinelID.String(), At: stamp(p.At), Iface: p.Iface, Observed: PortObserved{Heard: decoded(p.Heard)}}
}

// Metric is one minute's summary of one metric.
type Metric struct {
	Sentinel string  `json:"sentinel"`
	At       string  `json:"at"`
	Iface    string  `json:"iface,omitempty"`
	Target   string  `json:"target,omitempty" jsonschema:"the server a probe measured, or gateway"`
	Metric   string  `json:"metric"`
	Stance   string  `json:"stance,omitempty"`
	N        int     `json:"n"`
	Min      float64 `json:"min"`
	Max      float64 `json:"max"`
	Mean     float64 `json:"mean"`
	Last     float64 `json:"last"`
}

func metric(m sentinelbus.Metric) Metric {
	return Metric{
		Sentinel: m.SentinelID.String(), At: stamp(m.At), Iface: m.Iface, Target: m.Target, Metric: m.Metric,
		Stance: m.Stance, N: m.N, Min: m.Min, Max: m.Max, Mean: m.Mean, Last: m.Last,
	}
}

// Event is one event a sentinel reported.
type Event struct {
	Sentinel string        `json:"sentinel"`
	At       string        `json:"at"`
	Type     string        `json:"type"`
	Iface    string        `json:"iface,omitempty"`
	Target   string        `json:"target,omitempty"`
	Episode  string        `json:"episode,omitempty" jsonschema:"groups an event with the ones that continue or end it, such as a probe's failing and recovered"`
	Observed EventObserved `json:"observed"`
}

type EventObserved struct {
	Body any `json:"body,omitempty"`
}

func event(e sentinelbus.Event) Event {
	return Event{
		Sentinel: e.SentinelID.String(), At: stamp(e.At), Type: e.Type, Iface: e.Iface, Target: e.Target,
		Episode: e.Episode, Observed: EventObserved{Body: decoded(e.Body)},
	}
}

// LogLine is one kept line of a sentinel's own logs.
type LogLine struct {
	Sentinel string      `json:"sentinel"`
	At       string      `json:"at"`
	Source   string      `json:"source"`
	Observed LogObserved `json:"observed"`
}

type LogObserved struct {
	Line string `json:"line"`
}

func logLine(l sentinelbus.LogLine) LogLine {
	return LogLine{Sentinel: l.SentinelID.String(), At: stamp(l.At), Source: l.Source, Observed: LogObserved{Line: l.Line}}
}

// Scan is what one scan heard.
type Scan struct {
	At       string       `json:"at"`
	Iface    string       `json:"iface"`
	Observed ScanObserved `json:"observed"`
}

type ScanObserved struct {
	APs any `json:"aps" jsonschema:"the access points heard: network name, BSSID, channel, signal, security"`
}

// Page is a bounded list's rows and how to get the rest.
type Page[T any] struct {
	Rows []T `json:"rows"`

	// More is true when there were more rows than the limit; Next says how
	// to get them.
	More bool   `json:"more"`
	Next string `json:"next,omitempty"`
}

// paged builds a Page from the bus's rows, saying how to get older ones:
// the rows are newest first, so the next page ends where this one does.
func paged[T, U any](rows sentinelbus.HistoryRows[T], view func(T) U, at func(T) time.Time) Page[U] {
	p := Page[U]{Rows: make([]U, 0, len(rows.Rows)), More: rows.More}
	for _, r := range rows.Rows {
		p.Rows = append(p.Rows, view(r))
	}
	if rows.More && len(rows.Rows) > 0 {
		p.Next = "There are older rows: call again with until = " + stamp(at(rows.Rows[len(rows.Rows)-1])) + "."
	}
	return p
}

// Alert is one alert and where it is (docs/07). Its summary names targets,
// interfaces and versions a sentinel reported, so it is observed.
type Alert struct {
	ID             string        `json:"id"`
	Sentinel       string        `json:"sentinel" jsonschema:"the sentinel's id"`
	SentinelName   string        `json:"sentinel_name"`
	Rule           string        `json:"rule" jsonschema:"sentinel_offline, probe_failing, update_rolled_back, join_failure_loop, drift, wired_degraded, stance_didnt_revert, segmentation_broken or port_topology"`
	Episode        string        `json:"episode" jsonschema:"the episode it is about; the events tool's rows with the same episode are what opened and cleared it"`
	State          string        `json:"state" jsonschema:"open, acknowledged or cleared"`
	Urgent         bool          `json:"urgent,omitempty"`
	OpenedAt       string        `json:"opened_at"`
	LastEventAt    string        `json:"last_event_at"`
	AcknowledgedAt string        `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string        `json:"acknowledged_by,omitempty"`
	ClearedAt      string        `json:"cleared_at,omitempty"`
	Flaps          int           `json:"flaps,omitzero" jsonschema:"how many times it cleared and came back within 15 minutes, and so was kept as this one alert"`
	Observed       AlertObserved `json:"observed"`
	URL            string        `json:"url"`
}

type AlertObserved struct {
	Summary string `json:"summary"`
}

func (a app) alert(al alertbus.Alert) Alert {
	return Alert{
		ID: al.ID.String(), Sentinel: al.SentinelID.String(), SentinelName: al.SentinelName,
		Rule: al.Rule.String(), Episode: al.Episode, State: al.State().String(), Urgent: al.Urgent,
		OpenedAt: stamp(al.OpenedAt), LastEventAt: stamp(al.LastEventAt),
		AcknowledgedAt: stamp(al.AcknowledgedAt), AcknowledgedBy: al.AcknowledgedByLabel, ClearedAt: stamp(al.ClearedAt),
		Flaps:    al.Flaps,
		Observed: AlertObserved{Summary: al.Summary},
		URL:      a.base.JoinPath("sites", al.SiteID.String(), "alerts").String(),
	}
}
