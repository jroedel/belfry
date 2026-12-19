package alertdb_test

import (
	"encoding/json/jsontext"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/mail"
)

// join gives a new person a role at the site, through an invitation.
func (f fixture) join(email string, role sitebus.Role) userbus.Person {
	f.t.Helper()
	ctx := f.t.Context()
	_, token, err := f.sites.Invite(ctx, f.now, f.owner, f.access, f.site.ID, email, role)
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := f.users.EnsurePerson(ctx, f.now, email, "")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.sites.AcceptInvitation(ctx, f.now, p, token); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// notify runs Notify at after past f.now, checks how many messages went,
// and returns them.
func (f fixture) notify(after time.Duration, want int) []mail.Message {
	f.t.Helper()
	before := f.mail.Len()
	n, err := f.alerts.Notify(f.t.Context(), f.now.Add(after))
	if err != nil || n != want || f.mail.Len()-before != want {
		f.t.Fatalf("at +%v: sent %d (recorded %d), %v; want %d", after, n, f.mail.Len()-before, err, want)
	}
	var out []mail.Message
	for i := before + 1; i <= f.mail.Len(); i++ {
		m, _ := f.mail.Await(f.t.Context(), i)
		out = append(out, m)
	}
	return out
}

var ackToken = regexp.MustCompile(`/alerts/acknowledge\?token=(\S+)`)

func tokenIn(t *testing.T, m mail.Message) string {
	t.Helper()
	got := ackToken.FindStringSubmatch(m.Text)
	if got == nil {
		t.Fatalf("no acknowledge link in:\n%s", m.Text)
	}
	token, err := url.QueryUnescape(got[1])
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// An owner is subscribed without asking: one message when the alert opens,
// with an acknowledge link, and one when it clears, without.
func TestAMessageWhenAnAlertOpensAndClears(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now, failing(f.now, "eth0", "http://www.example.org/204", "http"))

	f.report(s, f.now.Add(10*time.Minute)) // the heartbeat
	f.evaluate(10*time.Minute, 1, 0)
	msgs := f.notify(10*time.Minute, 1)
	m := msgs[0]
	if m.To != "owner@example.org" || m.Subject != "Site A · a-hall: HTTP failing to http[:]//www[.]example.org/204 on eth0" {
		t.Errorf("the message = %q to %q", m.Subject, m.To)
	}
	for _, want := range []string{"Opened:   2026-11-28 09:10 (UTC)", "probe.failing", "https://belfry.example.org/sites/" + f.site.ID.String() + "/alerts", "https://belfry.example.org/me", "token="} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("the message doesn't say %q:\n%s", want, m.Text)
		}
	}
	f.notify(11*time.Minute, 0)

	f.report(s, f.now.Add(12*time.Minute), wire.Item{At: f.now.Add(12 * time.Minute), Iface: "eth0", Target: "http://www.example.org/204", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"http"}`)})
	f.evaluate(12*time.Minute, 0, 1)
	// The news that it cleared waits 15 minutes, in case it comes back.
	f.notify(26*time.Minute, 0)
	m = f.notify(27*time.Minute, 1)[0]
	if !strings.HasPrefix(m.Subject, "Cleared: Site A · a-hall:") || strings.Contains(m.Text, "token=") || !strings.Contains(m.Text, "Cleared:  2026-11-28 09:12 (UTC)") {
		t.Errorf("the clear message = %q:\n%s", m.Subject, m.Text)
	}
	f.notify(28*time.Minute, 0)
}

// An alert that clears and comes back within 15 minutes is one alert: one
// message when it opens, none while it flaps, and one when it has stayed
// clear, which says it flapped (#79).
func TestAFlappingAlertIsMailedOnce(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	recovered := func(at time.Duration) wire.Item {
		return wire.Item{At: f.now.Add(at), Iface: "wlan0", Target: "gateway", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"gw"}`)}
	}

	f.report(s, f.now, failing(f.now, "wlan0", "gateway", "gw"))
	f.report(s, f.now.Add(5*time.Minute))
	f.evaluate(5*time.Minute, 1, 0)
	f.notify(5*time.Minute, 1)
	for _, m := range []time.Duration{6, 12, 13, 19} {
		at := m * time.Minute
		if m == 6 || m == 13 {
			f.report(s, f.now.Add(at), recovered(at))
			f.evaluate(at, 0, 1)
		} else {
			f.report(s, f.now.Add(at-5*time.Minute), failing(f.now.Add(at-5*time.Minute), "wlan0", "gateway", "gw"))
			f.report(s, f.now.Add(at))
			f.evaluate(at, 0, 0)
		}
		f.notify(at, 0)
	}
	if got := f.list(); len(got) != 1 || got[0].Flaps != 2 {
		t.Fatalf("alerts = %+v; want one, which flapped twice", got)
	}

	f.report(s, f.now.Add(20*time.Minute), recovered(20*time.Minute))
	f.evaluate(20*time.Minute, 0, 1)
	f.notify(34*time.Minute, 0)
	m := f.notify(35*time.Minute, 1)[0]
	if !strings.HasPrefix(m.Subject, "Cleared: ") || !strings.Contains(m.Text, "came back within 15 minutes twice") {
		t.Errorf("the clear message = %q:\n%s", m.Subject, m.Text)
	}
}

// While the gateway doesn't answer, what fails over the same interface
// because of it doesn't alert of its own; nor does a probe while the
// sentinel is silent (#79).
func TestOneCauseOneAlert(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now,
		failing(f.now, "wlan0", "gateway", "gw"),
		failing(f.now, "wlan0", "192.0.2.53", "dns"),
		failing(f.now, "wlan0", "time.example.org", "ntp"),
		failing(f.now, "eth0", "198.51.100.53", "dns"))
	f.report(s, f.now.Add(10*time.Minute))
	f.evaluate(10*time.Minute, 2, 0) // the gateway's, and eth0's DNS

	// The gateway answers; DNS over wlan0 still doesn't, and alerts now.
	f.report(s, f.now.Add(11*time.Minute), wire.Item{At: f.now.Add(11 * time.Minute), Iface: "wlan0", Target: "gateway", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"gw"}`)})
	f.evaluate(11*time.Minute, 2, 1)

	// Silent, a sentinel's probe failures wait for it.
	f.report(s, f.now.Add(12*time.Minute), failing(f.now.Add(12*time.Minute), "eth0", "http://www.example.org/204", "http"))
	f.report(s, f.now.Add(23*time.Minute))
	if _, err := f.sentinels.Sweep(t.Context(), f.now.Add(26*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.evaluate(26*time.Minute, 0, 0)
}

// Reminders come every 12 hours, at most twice, and stop once somebody
// acknowledges.
func TestReminders(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now,
		failing(f.now, "wlan0", "gateway", "gw"),
		failing(f.now, "eth0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(10*time.Minute)) // the heartbeat
	f.evaluate(10*time.Minute, 2, 0)
	f.notify(10*time.Minute, 2)

	f.notify(10*time.Minute+11*time.Hour, 0)
	msgs := f.notify(10*time.Minute+12*time.Hour, 2)
	if !strings.HasPrefix(msgs[0].Subject, "Reminder: ") || !strings.Contains(msgs[0].Text, "reminder 1 of 2") {
		t.Errorf("the first reminder = %q:\n%s", msgs[0].Subject, msgs[0].Text)
	}

	// Acknowledging the gateway's stops its reminders; the DNS alert's
	// second comes, and then no more.
	var gw alertbus.Alert
	for _, a := range f.list() {
		if a.Episode == "probe:wlan0:gw:gateway" {
			gw = a
		}
	}
	if gw.Summary != "the gateway failing on wlan0" {
		t.Fatalf("no gateway alert: %+v", f.list())
	}
	if err := f.alerts.Acknowledge(t.Context(), f.now.Add(13*time.Hour), f.owner, f.access, f.site.ID, gw.ID); err != nil {
		t.Fatal(err)
	}
	msgs = f.notify(10*time.Minute+24*time.Hour, 1)
	if !strings.Contains(msgs[0].Subject, "DNS failing") || !strings.Contains(msgs[0].Text, "reminder 2 of 2") {
		t.Errorf("the second reminder = %q:\n%s", msgs[0].Subject, msgs[0].Text)
	}
	f.notify(10*time.Minute+36*time.Hour, 0)
}

// Viewers hear nothing until they subscribe, and get no acknowledge link;
// quiet hours hold mail back, and an alert that opened and cleared within
// them is one message.
func TestViewersAndQuietHours(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	viewer := f.join("viewer@example.org", sitebus.RoleViewer)
	s := f.enrol("a-hall")

	viewerAccess, err := f.sites.Access(ctx, viewer.ID)
	if err != nil {
		t.Fatal(err)
	}
	subs, err := f.alerts.Subscriptions(ctx, viewer.ID, viewerAccess, []uuid.UUID{f.site.ID})
	if err != nil || subs[f.site.ID] != (alertbus.Subscription{Subscribed: false, Default: true}) {
		t.Fatalf("a viewer's subscription = %+v, %v", subs, err)
	}
	if err := f.alerts.SetSubscription(ctx, f.now, viewer.ID, viewerAccess, f.site.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := f.alerts.SetSubscription(ctx, f.now, viewer.ID, sitebus.Access{}, f.site.ID, true); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("subscribing to a site you can't see = %v", err)
	}

	// The owner is quiet from 08:00 to 10:00 UTC (the site's zone).
	if err := f.alerts.SetQuietHours(ctx, f.owner.ID, &alertbus.Quiet{Start: 8 * 60, End: 8 * 60}); !errors.Is(err, alertbus.ErrInvalid) {
		t.Errorf("quiet hours that end when they start = %v", err)
	}
	if err := f.alerts.SetQuietHours(ctx, f.owner.ID, &alertbus.Quiet{Start: 8 * 60, End: 10 * 60}); err != nil {
		t.Fatal(err)
	}

	f.report(s, f.now, failing(f.now, "eth0", "gateway", "gw"))
	f.report(s, f.now.Add(5*time.Minute)) // the heartbeat
	f.evaluate(5*time.Minute, 1, 0)
	msgs := f.notify(5*time.Minute, 1)
	if msgs[0].To != "viewer@example.org" || strings.Contains(msgs[0].Text, "token=") {
		t.Errorf("during the owner's quiet hours, the message = %q to %q:\n%s", msgs[0].Subject, msgs[0].To, msgs[0].Text)
	}

	f.report(s, f.now.Add(20*time.Minute), wire.Item{At: f.now.Add(20 * time.Minute), Iface: "eth0", Target: "gateway", Type: "probe.recovered", Body: jsontext.Value(`{"probe":"gw"}`)})
	f.evaluate(20*time.Minute, 0, 1)
	msgs = f.notify(35*time.Minute, 1)
	if msgs[0].To != "viewer@example.org" || !strings.HasPrefix(msgs[0].Subject, "Cleared: ") {
		t.Errorf("the viewer's clear message = %q to %q", msgs[0].Subject, msgs[0].To)
	}

	f.notify(59*time.Minute, 0)
	msgs = f.notify(time.Hour, 1)
	if msgs[0].To != "owner@example.org" || !strings.HasPrefix(msgs[0].Subject, "Opened and cleared: ") {
		t.Errorf("after the quiet hours, the owner's message = %q to %q", msgs[0].Subject, msgs[0].To)
	}

	// Unsubscribed, the owner hears of no new alert.
	if err := f.alerts.SetSubscription(ctx, f.now, f.owner.ID, f.access, f.site.ID, false); err != nil {
		t.Fatal(err)
	}
	f.report(s, f.now.Add(2*time.Hour), failing(f.now.Add(2*time.Hour), "eth0", "192.0.2.53", "dns"))
	f.report(s, f.now.Add(2*time.Hour+10*time.Minute)) // the heartbeat
	f.evaluate(2*time.Hour+10*time.Minute, 1, 0)
	if msgs := f.notify(2*time.Hour+10*time.Minute, 1); msgs[0].To != "viewer@example.org" {
		t.Errorf("after the owner unsubscribed, the message went to %q", msgs[0].To)
	}
}

// An urgent alert is mailed during quiet hours.
func TestAnUrgentAlertBreaksQuietHours(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now)
	if err := f.alerts.SetQuietHours(t.Context(), f.owner.ID, &alertbus.Quiet{Start: 22 * 60, End: 23 * 60}); err != nil {
		t.Fatal(err)
	}
	// 22:00 UTC, inside them.
	at := 13 * time.Hour
	for _, after := range []time.Duration{3 * time.Minute, 6 * time.Minute} {
		if _, err := f.sentinels.Sweep(t.Context(), f.now.Add(at+after)); err != nil {
			t.Fatal(err)
		}
	}
	f.evaluate(at+6*time.Minute, 1, 0)
	if m := f.notify(at+6*time.Minute, 1)[0]; !strings.HasPrefix(m.Subject, "Urgent: Site A · a-hall: offline") {
		t.Errorf("the urgent message = %q", m.Subject)
	}
}

// The link in the message shows its alert without acknowledging it, then
// acknowledges it once, as its person, and works for nobody who is no
// longer an admin.
func TestTheAcknowledgeLink(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	admin := f.join("admin@example.org", sitebus.RoleAdmin)
	s := f.enrol("a-hall")
	f.report(s, f.now,
		failing(f.now, "eth0", "gateway", "gw"),
		wire.Item{At: f.now, Type: "sentinel.update_rolled_back", Body: jsontext.Value(`{"from":"v0.1.0","to":"v0.1.1"}`)})
	f.report(s, f.now.Add(5*time.Minute)) // the heartbeat
	f.evaluate(5*time.Minute, 2, 0)
	msgs := f.notify(5*time.Minute, 4)

	byTo := map[string][]mail.Message{}
	for _, m := range msgs {
		byTo[m.To] = append(byTo[m.To], m)
	}
	var probeLink, rollbackLink string
	for _, m := range byTo["admin@example.org"] {
		if strings.Contains(m.Subject, "gateway") {
			probeLink = tokenIn(t, m)
		} else {
			rollbackLink = tokenIn(t, m)
		}
	}

	view, err := f.alerts.ByLink(ctx, f.now.Add(6*time.Minute), probeLink)
	if err != nil || view.Person.ID != admin.ID || view.SiteName != "Site A" || view.Alert.State() != alertbus.StateOpen {
		t.Fatalf("reading the link = %+v, %v", view, err)
	}
	if _, err := f.alerts.ByLink(ctx, f.now, probeLink+"x"); !errors.Is(err, alertbus.ErrNotFound) {
		t.Errorf("a wrong token = %v", err)
	}
	if _, err := f.alerts.ByLink(ctx, f.now.Add(8*24*time.Hour), probeLink); !errors.Is(err, alertbus.ErrNotFound) {
		t.Errorf("an expired link = %v", err)
	}

	if _, err := f.alerts.AcknowledgeByLink(ctx, f.now.Add(7*time.Minute), probeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := f.alerts.AcknowledgeByLink(ctx, f.now.Add(8*time.Minute), probeLink); !errors.Is(err, alertbus.ErrNotFound) {
		t.Errorf("a link used twice = %v", err)
	}
	got := f.list()
	var probe alertbus.Alert
	for _, a := range got {
		if a.Rule == alertbus.RuleProbeFailing {
			probe = a
		}
	}
	if probe.State() != alertbus.StateAcknowledged || probe.AcknowledgedBy != admin.ID {
		t.Errorf("after the link, the alert = %+v", probe)
	}

	entries, err := f.audit.List(ctx, auditbus.Filter{SiteID: f.site.ID})
	if err != nil || entries[0].Verb != auditbus.AlertAcknowledge || entries[0].Actor.ID != admin.ID.String() || entries[0].Reason == "" {
		t.Errorf("the newest audit entry = %+v, %v", entries[0], err)
	}

	// Made a viewer, the admin's other link no longer works.
	if _, err := f.pool.Exec(ctx, "UPDATE membership SET role = 'viewer' WHERE person_id = $1", admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.alerts.AcknowledgeByLink(ctx, f.now.Add(9*time.Minute), rollbackLink); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a demoted admin's link = %v", err)
	}
}

// An alert older than a day when first seen, as after belfry was down,
// is marked seen without mail.
func TestAnOldAlertIsNotMailed(t *testing.T) {
	f := setup(t)
	s := f.enrol("a-hall")
	f.report(s, f.now, failing(f.now, "eth0", "gateway", "gw"))
	f.report(s, f.now.Add(5*time.Minute)) // the heartbeat
	f.evaluate(5*time.Minute, 1, 0)
	f.notify(25*time.Hour, 0)
	f.notify(25*time.Hour+time.Minute, 0)
}
