// Package wire is the sentinel protocol's types and its request signature
// (docs/05): what a sentinel sends belfry and what belfry answers. Both
// binaries import it, and nothing else passes between them.
//
// JSON through encoding/json/v2, like the rest of belfry. Its defaults are
// the ones the protocol wants: field names match exactly, unknown fields
// are ignored (docs/05, "Versions": both sides ignore fields they don't
// know), []byte is base64, and time.Time is RFC 3339.
//
// Changing a type here changes what is on the wire. Add fields; never
// rename or remove one while a sentinel that sends it may still be running.
package wire

import (
	"encoding/json/jsontext"
	"time"
)

// Protocol is the protocol version this build speaks. belfry accepts it and
// the one before it (docs/05, "Versions").
const Protocol = 1

// Paths. Enrol and Time are unsigned; everything under /v1/sentinel/ is
// signed.
const (
	PathEnrol    = "/v1/enrol"
	PathTime     = "/v1/time"
	PathBatch    = "/v1/sentinel/batch"
	PathCommands = "/v1/sentinel/commands"
	PathAck      = "/v1/sentinel/ack"
)

// EnrolRequest is what `sentinel enrol` sends, once, with the code an admin
// was given.
type EnrolRequest struct {
	Code string `json:"code"`

	// SignKey is the sentinel's Ed25519 public key (32 bytes), which every
	// later request is signed with.
	SignKey []byte `json:"sign_key"`

	// SealKey is its X25519 public key (32 bytes), to which belfry seals
	// network passwords.
	SealKey []byte `json:"seal_key"`

	Version  string `json:"version"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
}

// EnrolAnswer is belfry's answer to a good code.
type EnrolAnswer struct {
	Sentinel string `json:"sentinel"`
	Site     string `json:"site"`
	Name     string `json:"name"`
	Profile  string `json:"profile"`

	// Tailnet is how to join belfry's tailnet. Absent until belfry has a
	// tailnet; the sentinel then reaches belfry on the fallback path only.
	Tailnet *TailnetJoin `json:"tailnet,omitempty"`

	Settings Settings `json:"settings"`
}

// TailnetJoin is a single-use auth key and the name belfry has on the
// tailnet (docs/05, "Enrolment").
type TailnetJoin struct {
	AuthKey string `json:"auth_key"`
	Belfry  string `json:"belfry"`
}

// Settings is what a site tells its sentinels about how to run. It grows as
// the probes arrive; a sentinel uses its own default for anything absent.
type Settings struct {
	// BatchSeconds is how often a batch is sent when nothing hurries it.
	BatchSeconds int `json:"batch_seconds,omitempty"`
}

// TimeAnswer is GET /v1/time: belfry's clock, for a sentinel whose own can't
// be trusted.
type TimeAnswer struct {
	Time time.Time `json:"time"`
}

// Batch is what a sentinel sends about once a minute, or sooner when there
// are events (docs/05, "What is sent"). An empty one is a heartbeat.
type Batch struct {
	Protocol int    `json:"protocol"`
	Sentinel string `json:"sentinel"`
	Version  string `json:"version"`

	// ClockOffsetMS is how far the sentinel's own clock is from belfry's,
	// when it has had to sign with belfry's time instead (docs/05,
	// "Reaching belfry"). Zero when its clock is good.
	ClockOffsetMS int64 `json:"clock_offset_ms,omitempty"`

	Items []Item `json:"items"`
}

// Item is one thing a sentinel reports. Kind says which fields are set.
//
// Kind is a string on the wire, and Item.KindOf reads it: a newer sentinel
// may send a kind this belfry doesn't know, and one unknown item must not
// make the whole batch unreadable.
type Item struct {
	Seq   int64     `json:"seq"`
	Kind  string    `json:"kind"`
	At    time.Time `json:"at"`
	Iface string    `json:"iface,omitempty"`

	// observation: a one-minute summary of one metric.
	Metric string  `json:"metric,omitempty"`
	Stance string  `json:"stance,omitempty"`
	N      int     `json:"n,omitempty"`
	Min    float64 `json:"min,omitempty"`
	Max    float64 `json:"max,omitempty"`
	Mean   float64 `json:"mean,omitempty"`
	Last   float64 `json:"last,omitempty"`

	// event: something discrete, typed, with a body.
	Type string         `json:"type,omitempty"`
	Body jsontext.Value `json:"body,omitempty"`

	// log: one line from the sentinel's own logs.
	Source string `json:"source,omitempty"`
	Line   string `json:"line,omitempty"`

	// link: what an interface is attached to, now.
	State jsontext.Value `json:"state,omitempty"`

	// scan: the access points one scan heard.
	APs jsontext.Value `json:"aps,omitempty"`
}

// KindOf reads the item's kind, and reports false for one this build
// doesn't know.
func (i Item) KindOf() (Kind, bool) {
	k, err := ParseKind(i.Kind)
	return k, err == nil
}

// BatchAnswer is belfry's answer to a batch: the highest sequence number it
// has stored for this sentinel. The sentinel drops its outbox up to there.
type BatchAnswer struct {
	Stored int64     `json:"stored"`
	Time   time.Time `json:"time"`
}

// Problem is the body of every error belfry's sentinel API answers with.
// Message is for a person reading the sentinel's log.
type Problem struct {
	Message string `json:"message"`
}
