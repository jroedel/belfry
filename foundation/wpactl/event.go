package wpactl

import (
	"strconv"
	"strings"
	"time"
)

// Kind is what an event says happened, of the events a join is made of.
type Kind int

const (
	// Other is any event this package doesn't read; Text has it whole.
	Other Kind = iota
	// Authenticating: it is trying to authenticate with BSSID (SME).
	Authenticating
	// Associating: it is trying to associate with BSSID, so any
	// authentication has finished.
	Associating
	// Associated: associated with BSSID; the key handshake comes next.
	Associated
	// Connected: the handshake is done; the link carries traffic.
	Connected
	// AuthRejected: the access point refused authentication, with Status.
	AuthRejected
	// AssocRejected: the access point refused association, with Status.
	AssocRejected
	// TempDisabled: the supplicant gave up on the network for a while;
	// Reason says why, such as WRONG_KEY.
	TempDisabled
	// Disconnected: the link ended, with Reason and whether this end
	// ended it (Locally).
	Disconnected
	// NotFound: no access point of the network was found.
	NotFound
)

// Event is one event from the supplicant.
type Event struct {
	Kind  Kind
	BSSID string

	// Status is an 802.11 status code, from a rejection.
	Status int
	// Reason is an 802.11 reason code from a disconnection, or the word
	// a temporary disable gives.
	Reason string
	// Locally is true when this end ended the link.
	Locally bool
	// FreqMHz is the frequency an attempt is on, from Authenticating and
	// Associating; 0 otherwise.
	FreqMHz int

	// Text is the event as the supplicant sent it, without its priority.
	Text string
	// At is when it arrived.
	At time.Time
}

// ParseEvent reads one event datagram, "<priority>text". ok is false for
// anything else.
func ParseEvent(raw string) (Event, bool) {
	raw = strings.TrimRight(raw, "\n")
	if !strings.HasPrefix(raw, "<") {
		return Event{}, false
	}
	end := strings.IndexByte(raw, '>')
	if end < 0 {
		return Event{}, false
	}
	text := raw[end+1:]
	ev := Event{Kind: Other, Text: text}

	switch {
	case strings.HasPrefix(text, "SME: Trying to authenticate with "):
		ev.Kind, ev.BSSID = Authenticating, firstWord(strings.TrimPrefix(text, "SME: Trying to authenticate with "))
		ev.FreqMHz, _ = strconv.Atoi(field(text, "freq"))
	case strings.HasPrefix(text, "Trying to associate with "):
		ev.Kind, ev.BSSID = Associating, firstWord(strings.TrimPrefix(text, "Trying to associate with "))
		ev.FreqMHz, _ = strconv.Atoi(field(text, "freq"))
	case strings.HasPrefix(text, "Associated with "):
		ev.Kind, ev.BSSID = Associated, firstWord(strings.TrimPrefix(text, "Associated with "))
	case strings.HasPrefix(text, "CTRL-EVENT-CONNECTED"):
		ev.Kind = Connected
		if _, after, ok := strings.Cut(text, "Connection to "); ok {
			ev.BSSID = firstWord(after)
		}
	case strings.HasPrefix(text, "CTRL-EVENT-AUTH-REJECT "):
		ev.Kind, ev.BSSID = AuthRejected, firstWord(strings.TrimPrefix(text, "CTRL-EVENT-AUTH-REJECT "))
		ev.Status, _ = strconv.Atoi(field(text, "status_code"))
	case strings.HasPrefix(text, "CTRL-EVENT-ASSOC-REJECT"):
		ev.Kind, ev.BSSID = AssocRejected, field(text, "bssid")
		ev.Status, _ = strconv.Atoi(field(text, "status_code"))
	case strings.HasPrefix(text, "CTRL-EVENT-SSID-TEMP-DISABLED"):
		ev.Kind, ev.Reason = TempDisabled, field(text, "reason")
	case strings.HasPrefix(text, "CTRL-EVENT-DISCONNECTED"):
		ev.Kind, ev.BSSID, ev.Reason = Disconnected, field(text, "bssid"), field(text, "reason")
		ev.Locally = field(text, "locally_generated") == "1"
	case strings.HasPrefix(text, "CTRL-EVENT-NETWORK-NOT-FOUND"):
		ev.Kind = NotFound
	}
	return ev, true
}

// field is the value of name=value in an event's text, "" without it.
func field(text, name string) string {
	for w := range strings.FieldsSeq(text) {
		if v, ok := strings.CutPrefix(w, name+"="); ok {
			return v
		}
	}
	return ""
}

func firstWord(s string) string {
	w, _, _ := strings.Cut(s, " ")
	return w
}
