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
	PathRetire   = "/v1/sentinel/retire"

	// Path204 answers 204 No Content to anyone, for the HTTP probe
	// (docs/04): a sentinel that gets anything else is behind something
	// that rewrites its traffic.
	Path204 = "/v1/204"
)

// RetiredMessage is the problem belfry answers a retired sentinel's
// requests with, under 410 Gone (docs/05, "Retiring"). The status is what
// a sentinel acts on; the words are for its log.
const RetiredMessage = "This sentinel was retired in belfry's console, and stops here. To use it again, enrol it with a new code."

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

// Settings is what a site tells its sentinels about how to run. A sentinel
// uses its own default for anything absent.
type Settings struct {
	// BatchSeconds is how often a batch is sent when nothing hurries it.
	BatchSeconds int `json:"batch_seconds,omitzero"`

	// Probes is where the passive probes go (docs/04, "Probe targets").
	Probes Probes `json:"probes"`

	// UpdateHold is the highest release the sentinel may install, "" for
	// none (docs/11, "Sentinels update themselves", step 3).
	UpdateHold string `json:"update_hold,omitempty"`

	// Thresholds is what the site's declared state says counts as weak,
	// for the checks a sentinel judges itself (docs/06). Zero is the
	// sentinel's own default. A sentinel older than this field ignores it,
	// as it ignores any member it doesn't know (docs/05).
	Thresholds Thresholds `json:"thresholds,omitzero"`

	// Version names these settings. belfry works it out from the rest; a
	// sentinel keeps it and acknowledges it, which is how belfry knows
	// whether a sentinel still needs a settings.update.
	Version string `json:"version,omitempty"`
}

// Thresholds is the part of a site's declared thresholds a sentinel uses.
// The probes' thresholds stay with belfry, which judges the summaries.
type Thresholds struct {
	// WeakDBm is the Wi-Fi signal below which a link is weak (link.weak).
	WeakDBm int `json:"weak_dbm,omitzero"`
}

// Probes is a site's probe targets. Besides these, a sentinel always probes
// its own gateway and the DNS servers its link was given, and compares its
// clock with belfry's.
type Probes struct {
	// DNSName is the name every DNS and DoT probe looks up.
	DNSName string `json:"dns_name"`

	// DNS is resolvers to query besides the link's own: an address, with a
	// port when it isn't 53.
	DNS []string `json:"dns"`

	// DoT is encrypted-DNS servers: a host name, with a port when it isn't
	// 853. A name, not an address, because the name is what the server's
	// certificate is checked against.
	DoT []string `json:"dot"`

	// HTTP is addresses that answer 204 No Content. Anything else, a
	// redirect above all, is what a captive portal looks like.
	HTTP []string `json:"http"`

	// NTP is time servers: a host name or an address, with a port when it
	// isn't 123.
	NTP []string `json:"ntp"`
}

// MaxWait is the longest a commands request is held open, in seconds
// (docs/05, "Commands"): under the 60 seconds a proxy on the way is likely
// to allow an idle request.
const MaxWait = 50

// CommandsAnswer is GET /v1/sentinel/commands?wait=N: the commands waiting
// for the sentinel, or none once N seconds have passed without one.
type CommandsAnswer struct {
	Commands []Command `json:"commands"`
}

// Command is one thing belfry asks of a sentinel. Body's shape depends on
// Kind.
type Command struct {
	// ID is what the sentinel acknowledges. belfry sends a command again
	// until it is acknowledged, so a sentinel may see one twice and must
	// treat the second as the first.
	ID   string         `json:"id"`
	Kind CommandKind    `json:"kind"`
	Body jsontext.Value `json:"body"`
}

// AckRequest is POST /v1/sentinel/ack.
type AckRequest struct {
	Acks []Ack `json:"acks"`
}

// Ack is a sentinel's answer to one command.
type Ack struct {
	ID      string  `json:"id"`
	Outcome Outcome `json:"outcome"`

	// Reason says why a command was refused: no such radio, a stance
	// already running, not supported by this hardware or this version.
	Reason string `json:"reason,omitempty"`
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
	ClockOffsetMS int64 `json:"clock_offset_ms,omitzero"`

	// Capabilities is what each of the sentinel's interfaces can do, sent
	// when it starts and again whenever it changes (a USB radio plugged
	// in), and absent otherwise. belfry keeps the last it was sent, and
	// offers only the stances a sentinel can run (docs/04, "Hardware").
	Capabilities []Capability `json:"capabilities,omitzero"`

	// Stance is the active stance the sentinel is running; absent while it
	// is passive. belfry reads it on every batch: a stance still reported
	// after its Until is one that didn't revert (docs/07).
	Stance *CurrentStance `json:"stance,omitzero"`

	// Failing is every probe target failing now. It is absent (nil) while
	// the sentinel can't say, as just after it starts, and empty when
	// nothing is failing: belfry clears the alert of a target that isn't
	// in it (docs/07), so the two must stay apart.
	Failing []FailingProbe `json:"failing,omitzero"`

	Items []Item `json:"items"`
}

// FailingProbe is a target failing now: what its probe.failing event said,
// and since when. Iface is the interface that event named, which may be
// none.
type FailingProbe struct {
	Probe  string    `json:"probe"`
	Target string    `json:"target"`
	Iface  string    `json:"iface,omitzero"`
	Since  time.Time `json:"since"`
}

// CurrentStance is the active stance a batch reports.
type CurrentStance struct {
	ID     string    `json:"id"`
	Stance Stance    `json:"stance"`
	Until  time.Time `json:"until"`
}

// StanceSet is stance.set's body: start this stance, replacing any that is
// running, until Until. The sentinel ends it by itself then, or sooner
// when it finishes or loses belfry (docs/04, "Stances").
type StanceSet struct {
	// ID is the stance's id, which its events and the batch's Stance carry.
	ID     string `json:"id"`
	Stance Stance `json:"stance"`

	// Params are the stance's own, as each stance defines them.
	Params jsontext.Value `json:"params,omitzero"`
	Until  time.Time      `json:"until"`

	// Sealed is a network password sealed to this sentinel's key, for a
	// stance that joins a network; it is opened and kept in memory for the
	// stance only.
	Sealed []byte `json:"sealed,omitzero"`

	// Audit is the id of the audit entry that started it.
	Audit string `json:"audit"`
}

// ConnectParams are a connect stance's parameters (docs/04, "Connect").
type ConnectParams struct {
	// Via is "wifi", or "vlan" for a VLAN on a trunk port.
	Via string `json:"via"`

	// Iface is the radio to use; empty picks a wireless interface that
	// doesn't carry the sentinel's own route to belfry. Via vlan, it is
	// the trunk.
	Iface string `json:"iface,omitzero"`

	// VLAN is the VLAN to connect to, via vlan: one the site declares on
	// the trunk. The Wi-Fi fields below are then empty.
	VLAN int `json:"vlan,omitzero"`

	// Network is the network's name, from the site's declared state.
	Network string `json:"network"`

	// Band limits the join to "2.4", "5" or "6"; BSSIDs to these access
	// points.
	Band   string   `json:"band,omitzero"`
	BSSIDs []string `json:"bssids,omitzero"`

	// Security is how to join: open, owe, wpa2-psk, wpa3-sae or
	// wpa3-transition; empty tries WPA2 and WPA3 with a password, and
	// open without one.
	Security string `json:"security,omitzero"`

	// FT is fast roaming: true only with it, false only without it, nil
	// as the network offers.
	FT *bool `json:"fast_roaming,omitzero"`

	// PMF is required, capable or off; empty is capable.
	PMF string `json:"pmf,omitzero"`

	// MAC is "own", the default, or "random".
	MAC string `json:"mac,omitzero"`

	// Path is "test": only the checks use the new connection, and the
	// sentinel reaches belfry as before. "all" arrives later.
	Path string `json:"path"`
}

// JoinLoopParams are a join loop's parameters (docs/04, "Join loop"): the
// network, as for a connect, and one or two settings to join it with,
// each Joins times, Gap seconds apart. Run is the test run its results
// belong to.
type JoinLoopParams struct {
	Network string   `json:"network"`
	Iface   string   `json:"iface,omitzero"`
	BSSIDs  []string `json:"bssids,omitzero"`

	Settings []JoinSetting `json:"settings"`
	Joins    int           `json:"joins"`
	Gap      int           `json:"gap_s"`

	Run string `json:"run"`
}

// JoinSetting is one way to join, as a connect's parameters say it; Name
// labels its results.
type JoinSetting struct {
	Name     string `json:"name"`
	Band     string `json:"band,omitzero"`
	Security string `json:"security,omitzero"`
	FT       *bool  `json:"fast_roaming,omitzero"`
	PMF      string `json:"pmf,omitzero"`
	MAC      string `json:"mac,omitzero"`
}

// JoinResult is a test item's body in a join loop: one join, as far as it
// got. Phases are each phase's milliseconds, in the order they happened;
// Failed is the phase it stopped in, with Reason, and empty for one that
// got through its first traffic.
type JoinResult struct {
	Setting string         `json:"setting"`
	N       int            `json:"n"`
	BSSID   string         `json:"bssid,omitzero"`
	Band    string         `json:"band,omitzero"`
	Phases  map[string]int `json:"phases"`
	TotalMS int            `json:"total_ms"`
	Failed  string         `json:"failed,omitzero"`
	Reason  string         `json:"reason,omitzero"`
}

// WalkaboutParams are a walkabout's parameters (docs/04, "Walkabout"):
// the radio to sample, and the test run its samples belong to. Iface empty
// samples the radio that carries the sentinel's own link, which a
// walkabout keeps.
type WalkaboutParams struct {
	Iface string `json:"iface,omitzero"`
	Run   string `json:"run"`
}

// PlaceTag is place.tag's body: where a walkabout's sentinel is from At,
// as a person tapped it. Tag is the tag's id, which each sample carries
// from then on; empty, with Place, when the last tag was undone and none
// is left before it.
type PlaceTag struct {
	Run   string    `json:"run"`
	Tag   string    `json:"tag"`
	Place string    `json:"place"`
	At    time.Time `json:"at"`
}

// WalkSample is a test item's body in a walkabout: the sampled radio's
// link, once a second, and the place tag it was carried in. A radio
// attached to nothing has Associated false and nothing else. Retries are
// the transmit retries since the sample before.
type WalkSample struct {
	Tag        string  `json:"tag,omitzero"`
	Associated bool    `json:"associated"`
	SSID       string  `json:"ssid,omitzero"`
	BSSID      string  `json:"bssid,omitzero"`
	Band       string  `json:"band,omitzero"`
	Channel    int     `json:"channel,omitzero"`
	SignalDBm  int     `json:"signal_dbm,omitzero"`
	TxMbps     float64 `json:"tx_mbps,omitzero"`
	RxMbps     float64 `json:"rx_mbps,omitzero"`
	Retries    int     `json:"retries,omitzero"`
}

// WalkScan is a walkabout's scan, every 30 seconds, as a test item: the
// place tag, and the access points heard, as a scan item has them.
type WalkScan struct {
	Tag string         `json:"tag,omitzero"`
	APs jsontext.Value `json:"aps"`
}

// SegmentationParams are a segmentation run's parameters (docs/04,
// "Segmentation on a trunk port"): the trunk interface, the VLANs the
// site declares on it with what each must and must not reach, and the
// test run its results belong to.
type SegmentationParams struct {
	Iface string    `json:"iface"`
	VLANs []SegVLAN `json:"vlans"`
	Run   string    `json:"run"`
}

// SegVLAN is one VLAN to bring up and try from. Gateway is its declared
// gateway, which a target naming this VLAN tries; empty, the run uses the
// one its DHCP server handed out, once it has been on it.
type SegVLAN struct {
	ID      int         `json:"id"`
	Name    string      `json:"name,omitzero"`
	Gateway string      `json:"gateway,omitzero"`
	Must    []SegTarget `json:"must,omitzero"`
	MustNot []SegTarget `json:"must_not,omitzero"`
}

// SegTarget is one thing to try: Host (an address or a name), the gateway
// of VLAN, or the internet; a TCP connect to Port, or an ICMP echo without
// one. Label is how the declared state writes it, which the results name
// it by.
type SegTarget struct {
	Host     string `json:"host,omitzero"`
	VLAN     int    `json:"vlan,omitzero"`
	Internet bool   `json:"internet,omitzero"`
	Port     int    `json:"port,omitzero"`
	Label    string `json:"label"`
}

// SegVLANResult is a test item's body in segmentation: one VLAN, brought
// up on Iface (the subinterface), with the address, gateway, DNS servers
// and DHCP server it got, and each try from it. Failed is the step it
// stopped at, "vlan" or "dhcp", with Reason; its tries were then not made.
type SegVLANResult struct {
	VLAN       int      `json:"vlan"`
	Iface      string   `json:"iface"`
	Addr       string   `json:"addr,omitzero"`
	Gateway    string   `json:"gateway,omitzero"`
	DNS        []string `json:"dns,omitzero"`
	DHCPServer string   `json:"dhcp_server,omitzero"`
	Failed     string   `json:"failed,omitzero"`
	Reason     string   `json:"reason,omitzero"`
	Tries      []SegTry `json:"tries,omitzero"`
}

// SegTry is one try from a VLAN. Want is "must" or "must_not"; Got is
// reachable, unreachable or filtered, and empty for a try that couldn't
// be made, with Why. Pass is whether Got is what was wanted: a must
// passes only reachable, a must_not unreachable or filtered.
type SegTry struct {
	Target string `json:"target"`
	Want   string `json:"want"`
	Got    string `json:"got,omitzero"`
	Addr   string `json:"addr,omitzero"`
	MS     int    `json:"ms,omitzero"`
	Pass   bool   `json:"pass"`
	Why    string `json:"why,omitzero"`
}

// StanceStop is stance.stop's body.
type StanceStop struct {
	ID string `json:"id"`
}

// Capability is what one interface can do.
type Capability struct {
	Iface    string `json:"iface"`
	Wireless bool   `json:"wireless,omitzero"`

	// Bands are a radio's bands: "2.4", "5", "6".
	Bands []string `json:"bands,omitzero"`

	// Monitor is whether the radio can listen in monitor mode.
	Monitor bool `json:"monitor,omitzero"`

	// VLAN is whether a wired interface can carry 802.1Q subinterfaces,
	// which segmentation and a connect to a VLAN need.
	VLAN bool `json:"vlan,omitzero"`
}

// PortHeard is what one wired interface heard on its port in a minute,
// without asking (docs/04, "Port listen"): a port item's State. A minute
// that heard nothing is {}, and is still sent, since it is evidence of
// silence.
type PortHeard struct {
	// BPDUs is how many spanning-tree BPDUs arrived, and TCs how many of
	// them said the topology changed. Root, Bridge and Proto are the last
	// one's root bridge, sending bridge ("8000.02005e005301") and
	// protocol: stp, rstp, mstp or pvst+.
	BPDUs  int    `json:"bpdus,omitzero"`
	TCs    int    `json:"tcs,omitzero"`
	Root   string `json:"root,omitzero"`
	Bridge string `json:"bridge,omitzero"`
	Proto  string `json:"proto,omitzero"`

	// LLDP is the neighbour whose announcement holds now; nil when none
	// does.
	LLDP *LLDPNeighbour `json:"lldp,omitzero"`

	// DHCP is each DHCP server whose reply reached this port, and RAs each
	// IPv6 router that advertised itself.
	DHCP []DHCPHeard   `json:"dhcp,omitzero"`
	RAs  []RouterHeard `json:"ras,omitzero"`
}

// LLDPNeighbour is what an LLDP neighbour says of itself. Every field is
// as it sent it, so observed text.
type LLDPNeighbour struct {
	Chassis  string `json:"chassis"`
	Port     string `json:"port"`
	Name     string `json:"name,omitzero"`
	PortDesc string `json:"port_desc,omitzero"`
}

// DHCPHeard is one DHCP server heard in the minute: its identifier, the
// MAC its replies came from, how many, and the last one's offered address
// and router.
type DHCPHeard struct {
	Server  string `json:"server"`
	MAC     string `json:"mac,omitzero"`
	N       int    `json:"n"`
	Offered string `json:"offered,omitzero"`
	Router  string `json:"router,omitzero"`
}

// RouterHeard is one IPv6 router heard in the minute: its link-local
// address, its MAC, how many advertisements, and the prefixes the last
// one announced. Lifetime 0 says it isn't a default router.
type RouterHeard struct {
	Router   string   `json:"router"`
	MAC      string   `json:"mac,omitzero"`
	N        int      `json:"n"`
	Lifetime int      `json:"lifetime"`
	Prefixes []string `json:"prefixes,omitzero"`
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

	// Target is the server a probe's observation or event is about, as the
	// site's settings name it (an address, a host name or a URL), or
	// "gateway" for the link's own. Empty when the item is about no one
	// server.
	Target string `json:"target,omitempty"`

	// Run is the test run a test item belongs to (docs/05, "What is
	// sent"); set on test items only.
	Run string `json:"run,omitzero"`

	// observation: a one-minute summary of one metric.
	Metric string  `json:"metric,omitempty"`
	Stance string  `json:"stance,omitempty"`
	N      int     `json:"n,omitzero"`
	Min    float64 `json:"min,omitzero"`
	Max    float64 `json:"max,omitzero"`
	Mean   float64 `json:"mean,omitzero"`
	Last   float64 `json:"last,omitzero"`

	// event: something discrete, typed, with a body.
	Type string         `json:"type,omitempty"`
	Body jsontext.Value `json:"body,omitempty"`

	// log: one line from the sentinel's own logs.
	Source string `json:"source,omitempty"`
	Line   string `json:"line,omitempty"`

	// link: what an interface is attached to, now. An interface that went
	// away is sent with {}. port: a PortHeard.
	//
	// State and APs are omitzero, never omitempty: json/v2's omitempty
	// leaves out a value that encodes as {} or [], and those say something
	// here. v0.1.0 used omitempty, so a scan that heard nothing reached
	// belfry with no aps at all, and belfry dropped it.
	State jsontext.Value `json:"state,omitzero"`

	// scan: the access points one scan heard; [] when it heard none.
	APs jsontext.Value `json:"aps,omitzero"`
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
