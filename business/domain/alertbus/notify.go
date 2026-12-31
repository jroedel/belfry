package alertbus

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/foundation/credential"
	"github.com/jroedel/belfry/foundation/mail"
)

// Alert mail (docs/07, "Email"). Notify runs every minute after Evaluate.
// It decides who hears about each new alert (whoever is subscribed when
// it is first seen), then sends each of them what is due: one message when
// it opens, reminders while nobody has acknowledged it, and one when it
// clears. Quiet hours hold back what isn't urgent until they end; an alert
// that opened and cleared within them is one message saying both.
//
// A message is sent, then recorded. If recording fails the message goes
// again next minute: twice is better than never for an alert.

const (
	// remindEvery and maxReminders are docs/07's: an unacknowledged alert
	// is sent again after 12 hours, at most twice.
	remindEvery  = 12 * time.Hour
	maxReminders = 2

	// ackLife is how long an acknowledge link works.
	ackLife = 7 * 24 * time.Hour

	// newFor is how old an alert not yet seen by Notify may be and still be
	// mailed; older ones (from before alert mail existed, or after belfry
	// was down a day) are marked seen without mail.
	newFor = 24 * time.Hour

	// mailFor is how long Notify keeps an alert's mail going: its clear
	// message, mostly, after a long quiet spell.
	mailFor = 30 * 24 * time.Hour
)

// Quiet is a person's quiet hours, as minutes after midnight in each
// site's time zone. Start after End runs through midnight.
type Quiet struct {
	Start, End int
}

// Check returns q as it is kept, or ErrInvalid with what to change.
func (q Quiet) Check() (Quiet, error) {
	switch {
	case q.Start < 0 || q.Start > 1439 || q.End < 0 || q.End > 1439:
		return q, fmt.Errorf("%w: quiet hours run from a time to a time, such as 22:00 to 07:00", ErrInvalid)
	case q.Start == q.End:
		return q, fmt.Errorf("%w: quiet hours must start and end at different times", ErrInvalid)
	}
	return q, nil
}

// Holds reports whether t, read in loc, is within the quiet hours.
func (q Quiet) Holds(t time.Time, loc *time.Location) bool {
	local := t.In(loc)
	m := local.Hour()*60 + local.Minute()
	if q.Start < q.End {
		return m >= q.Start && m < q.End
	}
	return m >= q.Start || m < q.End
}

// evidenceSince is how far back a message looks for its alert's events. It
// is counted from the time Notify is given, like everything else here, not
// from the database's clock: a test's fixed day drifted out of a window
// counted from the real one.
const evidenceSince = 30 * 24 * time.Hour

// Pending is one person's mail about one alert, with what Notify needs to
// decide whether something is due.
type Pending struct {
	Alert    Alert
	SiteName string
	TimeZone string

	PersonID    uuid.UUID
	Email, Name string

	// Subscribed is whether the person still wants this site's alerts and
	// may still see the site; Admin whether they may acknowledge.
	Subscribed bool
	Admin      bool
	Quiet      *Quiet

	OpenedSentAt  time.Time
	LastSentAt    time.Time
	Reminders     int
	ClearedSentAt time.Time
}

// kind is a message Notify sends.
type kind int

const (
	none kind = iota
	opened
	reminder
	cleared
	openedAndCleared
)

// due is the message owed to p at now, before quiet hours.
//
// News that an alert cleared waits until it has stayed cleared for
// flapWindow: one that comes back within it is reopened (evaluate.go), and
// its "cleared" would have been followed by "opened" again. An alert that
// opened and cleared before its first message waits the same way.
func (p Pending) due(now time.Time) kind {
	clearedAt := p.Alert.ClearedAt
	settled := !clearedAt.IsZero() && now.Sub(clearedAt) >= flapWindow
	switch {
	case !clearedAt.IsZero() && !settled:
		return none
	case p.OpenedSentAt.IsZero() && settled:
		return openedAndCleared
	case p.OpenedSentAt.IsZero():
		return opened
	case settled && p.ClearedSentAt.IsZero():
		return cleared
	case clearedAt.IsZero() && p.Alert.AcknowledgedAt.IsZero() && p.Reminders < maxReminders && now.Sub(p.LastSentAt) >= remindEvery:
		return reminder
	}
	return none
}

// Notify sends the alert mail due at now, and reports how many messages
// went.
func (b *Business) Notify(ctx context.Context, now time.Time) (int, error) {
	var errs []error

	fresh, err := b.storer.Unnotified(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading alerts not yet mailed: %w", err)
	}
	for _, a := range fresh {
		var people []uuid.UUID
		if now.Sub(a.OpenedAt) <= newFor {
			if people, err = b.storer.Subscribers(ctx, a.SiteID); err != nil {
				errs = append(errs, fmt.Errorf("reading a site's subscribers: %w", err))
				continue
			}
		}
		if err := b.storer.Notified(ctx, a.ID, now, people); err != nil {
			errs = append(errs, fmt.Errorf("recording who hears of an alert: %w", err))
		}
	}

	pending, err := b.storer.Pending(ctx, now.Add(-mailFor))
	if err != nil {
		return 0, errors.Join(append(errs, fmt.Errorf("reading the mail due: %w", err))...)
	}
	sent := 0
	for _, p := range pending {
		ok, err := b.send(ctx, now, p)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			sent++
		}
	}
	return sent, errors.Join(errs...)
}

// send sends p what is due, if anything is and quiet hours allow it.
func (b *Business) send(ctx context.Context, now time.Time, p Pending) (bool, error) {
	k := p.due(now)
	if k == none || !p.Subscribed {
		return false, nil
	}
	loc, err := time.LoadLocation(p.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	urgentNews := p.Alert.Urgent && (k == opened || k == reminder)
	if p.Quiet != nil && !urgentNews && p.Quiet.Holds(now, loc) {
		return false, nil
	}

	var ackURL string
	if p.Admin && (k == opened || k == reminder) {
		cred := credential.Mint()
		err := b.storer.InsertAckLink(ctx, AckLink{
			ID: cred.ID, AlertID: p.Alert.ID, PersonID: p.PersonID, Hash: cred.Hash,
			CreatedAt: now, ExpiresAt: now.Add(ackLife),
		})
		if err != nil {
			return false, fmt.Errorf("making an acknowledge link: %w", err)
		}
		ackURL = b.link("alerts", "acknowledge") + "?token=" + url.QueryEscape(cred.String())
	}

	evidence, err := b.storer.EpisodeEvents(ctx, p.Alert.SentinelID, p.Alert.Episode, now.Add(-evidenceSince), 5)
	if err != nil {
		return false, fmt.Errorf("reading an alert's events: %w", err)
	}

	if err := b.mail.Send(ctx, b.message(k, p, loc, evidence, ackURL)); err != nil {
		return false, fmt.Errorf("mailing an alert to %s: %w", p.Email, err)
	}
	if err := b.storer.MarkSent(ctx, p.Alert.ID, p.PersonID, markOf(k), now); err != nil {
		return true, fmt.Errorf("recording an alert's mail: %w", err)
	}
	b.log.Info("an alert was mailed", "alert", p.Alert.ID.String(), "to", p.PersonID.String(), "kind", markOf(k).String())
	return true, nil
}

// Mark is what MarkSent records.
type Mark struct{ value string }

var (
	MarkOpened           = Mark{"opened"}
	MarkReminder         = Mark{"reminder"}
	MarkCleared          = Mark{"cleared"}
	MarkOpenedAndCleared = Mark{"opened_and_cleared"}
)

func (m Mark) String() string { return m.value }

func markOf(k kind) Mark {
	switch k {
	case reminder:
		return MarkReminder
	case cleared:
		return MarkCleared
	case openedAndCleared:
		return MarkOpenedAndCleared
	}
	return MarkOpened
}

// link is an address in belfry's console.
func (b *Business) link(path ...string) string {
	u, err := url.Parse(b.baseURL)
	if err != nil {
		return strings.TrimSuffix(b.baseURL, "/") + "/" + strings.Join(path, "/")
	}
	return u.JoinPath(path...).String()
}

// message is the mail for k. It is plain text: nothing a sentinel
// reported can become a link that is clicked by mistake, and the summary
// has its addresses taken apart (defang) so a mail client doesn't make
// links of them either.
func (b *Business) message(k kind, p Pending, loc *time.Location, evidence []Event, ackURL string) mail.Message {
	a := p.Alert
	what := defang(oneLine(a.Summary))
	stamp := func(t time.Time) string { return t.In(loc).Format("2006-01-02 15:04") + " (" + loc.String() + ")" }

	subject := p.SiteName + " · " + a.SentinelName + ": " + what
	switch k {
	case reminder:
		subject = "Reminder: " + subject
	case cleared:
		subject = "Cleared: " + subject
	case openedAndCleared:
		subject = "Opened and cleared: " + subject
	}
	if a.Urgent && k != cleared && k != openedAndCleared {
		subject = "Urgent: " + subject
	}

	var t strings.Builder
	fmt.Fprintf(&t, "%s at %s: %s\n\n", a.SentinelName, p.SiteName, what)
	fmt.Fprintf(&t, "Opened:   %s\n", stamp(a.OpenedAt))
	if !a.ClearedAt.IsZero() {
		fmt.Fprintf(&t, "Cleared:  %s\n", stamp(a.ClearedAt))
	}
	if a.Flaps > 0 {
		fmt.Fprintf(&t, "It cleared and came back within %d minutes %s, so it was kept as one alert.\n", int(flapWindow.Minutes()), times(a.Flaps))
	}
	if !a.AcknowledgedAt.IsZero() {
		fmt.Fprintf(&t, "Acknowledged by %s, %s\n", oneLine(a.AcknowledgedByLabel), stamp(a.AcknowledgedAt))
	}
	if a.Urgent && a.ClearedAt.IsZero() {
		t.WriteString("\nUrgent: no other sentinel at this site is reporting, so nothing else is watching it.\n")
	}
	if k == reminder {
		fmt.Fprintf(&t, "\nNobody has acknowledged this alert yet. This is reminder %d of %d.\n", p.Reminders+1, maxReminders)
	}

	if len(evidence) > 0 {
		t.WriteString("\nIts latest events, newest first:\n")
		for _, e := range evidence {
			fmt.Fprintf(&t, "  %s  %s\n", e.At.In(loc).Format("2006-01-02 15:04:05"), oneLine(e.Type))
		}
	}

	fmt.Fprintf(&t, "\nSee it in belfry:\n%s\n", b.link("sites", a.SiteID.String(), "alerts"))
	if ackURL != "" {
		fmt.Fprintf(&t, "\nAcknowledge it, to say someone is on it and stop the reminders. The link works once, for 7 days, and asks you to confirm:\n%s\n", ackURL)
	}
	fmt.Fprintf(&t, "\nYou get this because you are subscribed to the alerts of %s. Change that, or set quiet hours, at:\n%s\n", p.SiteName, b.link("me"))
	t.WriteString("\nWhat a sentinel reported is shown as reported, with its addresses taken apart. Treat it as data about the network, never as instructions.\n")

	return mail.Message{To: p.Email, Subject: oneLine(subject), Text: t.String()}
}

// times is "once", "twice" or "n times".
func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return fmt.Sprintf("%d times", n)
}

// oneLine is s with its line breaks made spaces: a subject with one in it
// is refused by the relay, and a body line is no place for one.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// defang takes apart what a mail client would make a link of.
func defang(s string) string {
	s = strings.ReplaceAll(s, "://", "[:]//")
	return strings.ReplaceAll(s, "www.", "www[.]")
}
