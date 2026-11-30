package consoleapp

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
)

// Alerts ---------------------------------------------------------------

type alertsView struct {
	Site    sitebus.Site
	Alerts  []alertbus.Alert
	Rules   alertbus.Rules
	Default bool
	Admin   bool
}

// alerts is a site's alerts: those open, and those of the last 30 days,
// with the site's rules below them.
func (a app) alerts(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}

	list, err := a.Alerts.Alerts(r.ctx(), a.Now(), r.access, id, 200)
	if !a.answer(w, r, "listing alerts", err) {
		return
	}

	rules, def, err := a.Alerts.SiteRules(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading alert rules", err) {
		return
	}

	a.render(w, r, http.StatusOK, "alerts", "Alerts", alertsView{
		Site: s, Alerts: list, Rules: rules, Default: def, Admin: r.access.CanAdmin(id),
	})
}

// acknowledgeAlert records that the person has seen an alert, and goes
// back to the page they pressed it on.
func (a app) acknowledgeAlert(w http.ResponseWriter, r request) {
	site, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	alert, ok := a.pathID(w, r, "alert")
	if !ok {
		return
	}

	if !a.answer(w, r, "acknowledging an alert", a.Alerts.Acknowledge(r.ctx(), a.Now(), r.person, r.access, site, alert)) {
		return
	}

	back := "/sites/" + site.String() + "/alerts"
	if r.PostFormValue("back") == "site" {
		back = "/sites/" + site.String()
	}
	see(w, r, back)
}

// setAlertRules saves the rules form, or with reset=1 returns the site to
// belfry's defaults. A checkbox left unticked turns its rule off.
func (a app) setAlertRules(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	var rules *alertbus.Rules
	if r.PostFormValue("reset") == "" {
		rules = &alertbus.Rules{
			Offline:           r.PostFormValue("offline") != "",
			Probe:             r.PostFormValue("probe") != "",
			GatewayMinutes:    number(r.PostFormValue("gateway_minutes")),
			OtherMinutes:      number(r.PostFormValue("other_minutes")),
			Rollback:          r.PostFormValue("rollback") != "",
			Join:              r.PostFormValue("join") != "",
			JoinCount:         number(r.PostFormValue("join_count")),
			JoinWithinMinutes: number(r.PostFormValue("join_within_minutes")),
			JoinClearMinutes:  number(r.PostFormValue("join_clear_minutes")),
			Drift:             r.PostFormValue("drift") != "",
			DriftMinutes:      number(r.PostFormValue("drift_minutes")),
			Wired:             r.PostFormValue("wired") != "",
			StanceStuck:       r.PostFormValue("stance_stuck") != "",
			Segmentation:      r.PostFormValue("segmentation") != "",
			Port:              r.PostFormValue("port") != "",
		}
	}

	if !a.answer(w, r, "changing alert rules", a.Alerts.SetRules(r.ctx(), a.Now(), r.person, r.access, id, rules)) {
		return
	}

	see(w, r, "/sites/"+id.String()+"/alerts")
}

// number is a form's whole number; anything else is 0, which the rules'
// check refuses with what to enter instead.
func number(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

// openAlerts is the alerts not cleared, of a list newest first.
func openAlerts(list []alertbus.Alert) []alertbus.Alert {
	var out []alertbus.Alert
	for _, al := range list {
		if al.State() != alertbus.StateCleared {
			out = append(out, al)
		}
	}
	return out
}

// Acknowledging from an alert's email ---------------------------------------

type ackView struct {
	View  alertbus.LinkView
	Token string
	Done  bool
}

// ackLink shows the alert a link is for, and a button to acknowledge it.
func (a app) ackLink(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	view, err := a.Alerts.ByLink(r.Context(), a.Now(), token)
	if a.linkFailed(w, r, err) {
		return
	}
	a.Pages.Render(w, r, http.StatusOK, "acknowledge", page.View{Title: "Acknowledge an alert", Data: ackView{View: view, Token: token}})
}

// ackByLink acknowledges as the person the link was sent to.
func (a app) ackByLink(w http.ResponseWriter, r *http.Request) {
	view, err := a.Alerts.AcknowledgeByLink(r.Context(), a.Now(), r.PostFormValue("token"))
	if a.linkFailed(w, r, err) {
		return
	}
	view.Alert, _ = a.Alerts.Reread(r.Context(), view.Alert)
	a.Pages.Render(w, r, http.StatusOK, "acknowledge", page.View{Title: "Acknowledged", Data: ackView{View: view, Done: true}})
}

// linkFailed answers a link that doesn't work. Every way a link can fail
// to work (wrong, spent, expired) reads the same, so the page says nothing
// a guesser could use.
func (a app) linkFailed(w http.ResponseWriter, r *http.Request, err error) bool {
	msg, status := "", http.StatusOK
	switch {
	case err == nil:
		return false
	case errors.Is(err, alertbus.ErrNotFound):
		status, msg = http.StatusNotFound, "This link doesn't work: it was used already, it is more than 7 days old, or it isn't whole. Open the alert in belfry and acknowledge it there."
	case errors.Is(err, sitebus.ErrForbidden):
		status, msg = http.StatusForbidden, "You are no longer an admin of this site, so you can't acknowledge its alerts. Ask one of its admins."
	default:
		a.fail(w, r, "acknowledging by link", err)
		return true
	}
	a.Pages.Render(w, r, status, "problem", page.View{Title: "Not done", Data: problemView{Message: msg}})
	return true
}
