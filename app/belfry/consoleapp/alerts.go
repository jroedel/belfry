package consoleapp

import (
	"net/http"
	"strconv"
	"strings"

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
