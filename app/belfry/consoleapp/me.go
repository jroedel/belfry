package consoleapp

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"uuid"

	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
)

// The person's own page (docs/03): who they are, their MCP keys, and
// how they hear about alerts (docs/07).

type meView struct {
	Keys []userbus.Key

	// Alerts is each site the person sees, and whether they get its mail;
	// QuietStart and QuietEnd their quiet hours as "22:00", empty for none.
	Alerts               []subscriptionRow
	QuietStart, QuietEnd string

	// Proposals is each site the person administers, and whether they
	// are mailed its new proposals.
	Proposals []proposalMailRow

	// NewKey is the key just made, shown this once; NewName is its name.
	NewKey, NewName string

	// MCP is the address an MCP client connects to.
	MCP string
}

func (a app) me(w http.ResponseWriter, r request) {
	a.showMe(w, r, "", "")
}

func (a app) showMe(w http.ResponseWriter, r request, newKey, newName string) {
	keys, err := a.Users.Keys(r.ctx(), r.person)
	if !a.answer(w, r, "listing keys", err) {
		return
	}

	sites, err := a.Sites.Sites(r.ctx(), r.access)
	if !a.answer(w, r, "listing sites", err) {
		return
	}
	ids := make([]uuid.UUID, 0, len(sites))
	for _, s := range sites {
		ids = append(ids, s.ID)
	}
	subs, err := a.Alerts.Subscriptions(r.ctx(), r.person.ID, r.access, ids)
	if !a.answer(w, r, "reading subscriptions", err) {
		return
	}
	rows := make([]subscriptionRow, 0, len(sites))
	for _, s := range sites {
		rows = append(rows, subscriptionRow{Site: s, Subscription: subs[s.ID]})
	}

	pm, err := a.Proposals.MailSubscriptions(r.ctx(), r.person.ID, r.access, ids)
	if !a.answer(w, r, "reading proposal mail", err) {
		return
	}
	var proposals []proposalMailRow
	for _, s := range sites {
		if on, ok := pm[s.ID]; ok {
			proposals = append(proposals, proposalMailRow{Site: s, On: on})
		}
	}

	quiet, err := a.Alerts.QuietHours(r.ctx(), r.person.ID)
	if !a.answer(w, r, "reading quiet hours", err) {
		return
	}
	var qStart, qEnd string
	if quiet != nil {
		qStart, qEnd = clock(quiet.Start), clock(quiet.End)
	}

	mcp := a.BaseURL + "/mcp"
	if u, err := url.Parse(a.BaseURL); err == nil {
		mcp = u.JoinPath("mcp").String()
	}

	a.render(w, r, http.StatusOK, "me", "You", meView{
		Keys: keys, NewKey: newKey, NewName: newName, MCP: mcp,
		Alerts: rows, QuietStart: qStart, QuietEnd: qEnd, Proposals: proposals,
	})
}

// createKey makes a key by hand and shows it once. Reloading the page
// doesn't show it again: it isn't kept anywhere it could be.
func (a app) createKey(w http.ResponseWriter, r request) {
	k, secret, err := a.Users.CreateKey(r.ctx(), a.Now(), r.person, r.PostFormValue("name"), "")
	if !a.answer(w, r, "making a key", err) {
		return
	}
	a.showMe(w, r, secret, k.Name)
}

func (a app) revokeKey(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "key")
	if !ok {
		return
	}
	if !a.answer(w, r, "revoking a key", a.Users.RevokeKey(r.ctx(), a.Now(), r.person, id)) {
		return
	}
	see(w, r, "/me")
}

type subscriptionRow struct {
	Site sitebus.Site
	alertbus.Subscription
}

type proposalMailRow struct {
	Site sitebus.Site
	On   bool
}

// proposalMail turns a site's proposal mail on (on=1) or off for the
// person.
func (a app) proposalMail(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	on := r.PostFormValue("on") == "1"
	if !a.answer(w, r, "changing proposal mail", a.Proposals.SetMailSubscription(r.ctx(), a.Now(), r.person.ID, r.access, id, on)) {
		return
	}
	see(w, r, "/me")
}

// subscribe turns a site's alert mail on (on=1) or off for the person.
func (a app) subscribe(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	on := r.PostFormValue("on") == "1"
	if !a.answer(w, r, "changing a subscription", a.Alerts.SetSubscription(r.ctx(), a.Now(), r.person.ID, r.access, id, on)) {
		return
	}
	see(w, r, "/me")
}

// setQuiet sets the person's quiet hours from two times, or with clear=1
// removes them.
func (a app) setQuiet(w http.ResponseWriter, r request) {
	var q *alertbus.Quiet
	if r.PostFormValue("clear") == "" {
		start, err1 := minutes(r.PostFormValue("start"))
		end, err2 := minutes(r.PostFormValue("end"))
		if err1 != nil || err2 != nil {
			a.answer(w, r, "", fmt.Errorf("%w: give quiet hours as two times, such as 22:00 and 07:00", alertbus.ErrInvalid))
			return
		}
		q = &alertbus.Quiet{Start: start, End: end}
	}
	if !a.answer(w, r, "changing quiet hours", a.Alerts.SetQuietHours(r.ctx(), r.person.ID, q)) {
		return
	}
	see(w, r, "/me")
}

// minutes reads "22:00" as minutes after midnight.
func minutes(s string) (int, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok {
		return 0, fmt.Errorf("%q is not a time", s)
	}
	hh, err := strconv.Atoi(h)
	if err != nil || hh < 0 || hh > 23 {
		return 0, fmt.Errorf("%q is not a time", s)
	}
	mm, err := strconv.Atoi(m)
	if err != nil || mm < 0 || mm > 59 || len(m) != 2 {
		return 0, fmt.Errorf("%q is not a time", s)
	}
	return hh*60 + mm, nil
}

// clock writes minutes after midnight as "07:00".
func clock(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }
