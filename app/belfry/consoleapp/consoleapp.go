// Package consoleapp is the console's pages for sites, the people at them,
// invitations and the audit log (docs/09, "The screens"). It took over / from
// the start page the sign-in pull request served.
//
// Every page is for a signed-in person, and every rule about who may do what
// is sitebus's: a handler reads the person's Access, hands the change to the
// bus, and turns the error it gets back into a page in one place, answer.
// Viewers get the same pages as admins without the forms; the forms being
// absent is a convenience, and the bus refusing is the rule.
package consoleapp

import (
	"context"
	"embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/mail"
	"github.com/jroedel/belfry/foundation/web"
)

//go:embed templates
var templates embed.FS

// Config is what the console needs.
type Config struct {
	Log       *slog.Logger
	Users     *userbus.Business
	Sites     *sitebus.Business
	Sentinels *sentinelbus.Business
	Alerts    *alertbus.Business
	Declared  *declaredbus.Business
	Proposals *proposalbus.Business
	Audit     *auditbus.Business
	Mail      mail.Sender
	Pages     *page.Renderer

	// BaseURL is the address people reach belfry at, for invitation links.
	BaseURL string

	// Now is the clock; time.Now outside tests.
	Now func() time.Time
}

type app struct{ Config }

// Routes adds the console's pages to mux.
func Routes(mux *http.ServeMux, cfg Config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	for name, file := range map[string]string{
		"sites":       "templates/sites.html",
		"site":        "templates/site.html",
		"audit":       "templates/audit.html",
		"invitation":  "templates/invitation.html",
		"problem":     "templates/problem.html",
		"enrolment":   "templates/enrolment.html",
		"sentinel":    "templates/sentinel.html",
		"remove":      "templates/remove.html",
		"probes":      "templates/probes.html",
		"passwords":   "templates/passwords.html",
		"connect":     "templates/connect.html",
		"joinloop":    "templates/joinloop.html",
		"testrun":     "templates/testrun.html",
		"walkstart":   "templates/walkstart.html",
		"walkabout":   "templates/walkabout.html",
		"segstart":    "templates/segstart.html",
		"segrun":      "templates/segrun.html",
		"proposal":    "templates/proposal.html",
		"me":          "templates/me.html",
		"alerts":      "templates/alerts.html",
		"acknowledge": "templates/acknowledge.html",
		"declared":    "templates/declared.html",
		"drift":       "templates/drift.html",

		"declared_edit": "templates/declared_edit.html",
	} {
		if err := cfg.Pages.Add(name, templates, file); err != nil {
			return err
		}
	}

	a := app{cfg}

	// "GET /{$}" matches / and nothing below it, so a mistyped address is
	// the mux's 404 rather than this page under another name.
	mux.Handle("GET /{$}", a.signedIn(a.sites))
	mux.Handle("POST /sites", a.signedIn(a.createSite))
	mux.Handle("GET /sites/{site}", a.signedIn(a.site))
	mux.Handle("POST /sites/{site}/archive", a.signedIn(a.archiveSite))
	mux.Handle("GET /sites/{site}/probes", a.signedIn(a.probes))
	mux.Handle("GET /sites/{site}/passwords", a.signedIn(a.passwords))
	mux.Handle("POST /sites/{site}/passwords", a.signedIn(a.setPassword))
	mux.Handle("POST /sites/{site}/probes", a.signedIn(a.setProbes))
	mux.Handle("POST /sites/{site}/invitations", a.signedIn(a.invite))
	mux.Handle("POST /sites/{site}/invitations/{inv}/withdraw", a.signedIn(a.withdraw))
	mux.Handle("POST /sites/{site}/members/{person}/role", a.signedIn(a.changeRole))
	mux.Handle("POST /sites/{site}/members/{person}/remove", a.signedIn(a.removeMember))
	mux.Handle("POST /sites/{site}/sentinels", a.signedIn(a.addSentinel))
	mux.Handle("POST /sites/{site}/update-hold", a.signedIn(a.setHold))
	mux.Handle("POST /sites/{site}/claude", a.signedIn(a.setClaude))
	mux.Handle("GET /sites/{site}/alerts", a.signedIn(a.alerts))
	mux.Handle("POST /sites/{site}/alerts/{alert}/acknowledge", a.signedIn(a.acknowledgeAlert))
	mux.Handle("POST /sites/{site}/alert-rules", a.signedIn(a.setAlertRules))
	mux.Handle("GET /sites/{site}/declared", a.signedIn(a.declared))
	mux.Handle("GET /sites/{site}/declared/draft", a.signedIn(a.editDeclared))
	mux.Handle("POST /sites/{site}/declared/draft", a.signedIn(a.saveDeclared))
	mux.Handle("POST /sites/{site}/declared/approve", a.signedIn(a.approveDeclared))
	mux.Handle("POST /sites/{site}/declared/discard", a.signedIn(a.discardDeclared))
	mux.Handle("POST /sites/{site}/declared/adopt", a.signedIn(a.adoptDeclared))
	mux.Handle("GET /sites/{site}/drift", a.signedIn(a.drift))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/update-check", a.signedIn(a.checkUpdate))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/stop-stance", a.signedIn(a.stopStance))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}/connect", a.signedIn(a.connectForm))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/connect", a.signedIn(a.connect))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}/join-loop", a.signedIn(a.joinLoopForm))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/join-loop", a.signedIn(a.joinLoop))
	mux.Handle("GET /sites/{site}/runs/{run}", a.signedIn(a.testRun))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}/walkabout", a.signedIn(a.walkaboutForm))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/walkabout", a.signedIn(a.walkabout))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}/segmentation", a.signedIn(a.segmentationForm))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/segmentation", a.signedIn(a.segmentation))
	mux.Handle("GET /sites/{site}/runs/{run}/live", a.signedIn(a.walkLivePart))
	mux.Handle("POST /sites/{site}/runs/{run}/tag", a.signedIn(a.tagPlace))
	mux.Handle("POST /sites/{site}/runs/{run}/tags/{tag}/undo", a.signedIn(a.untagPlace))
	mux.Handle("POST /sites/{site}/places", a.signedIn(a.addPlace))
	mux.Handle("POST /sites/{site}/places/remove", a.signedIn(a.removePlace))
	mux.Handle("GET /sites/{site}/proposals/{proposal}", a.signedIn(a.proposalPage))
	mux.Handle("POST /sites/{site}/proposals/{proposal}/approve", a.signedIn(a.approveProposal))
	mux.Handle("POST /sites/{site}/proposals/{proposal}/decline", a.signedIn(a.declineProposal))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}", a.signedIn(a.sentinel))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}/retire", a.signedIn(a.confirmRemove("retire")))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/retire", a.signedIn(a.retireSentinel))
	mux.Handle("GET /sites/{site}/sentinels/{sentinel}/uninstall", a.signedIn(a.confirmRemove("uninstall")))
	mux.Handle("POST /sites/{site}/sentinels/{sentinel}/uninstall", a.signedIn(a.uninstallSentinel))
	mux.Handle("GET /audit", a.signedIn(a.audit))
	mux.Handle("GET /me", a.signedIn(a.me))
	mux.Handle("POST /me/keys", a.signedIn(a.createKey))
	mux.Handle("POST /me/keys/{key}/revoke", a.signedIn(a.revokeKey))
	mux.Handle("POST /me/subscriptions/{site}", a.signedIn(a.subscribe))
	mux.Handle("POST /me/proposal-mail/{site}", a.signedIn(a.proposalMail))
	mux.Handle("POST /me/quiet", a.signedIn(a.setQuiet))

	// An alert email's acknowledge link (docs/07): the token is the
	// credential, so these need no session. The GET only shows the alert,
	// so a mail scanner that fetches the link acknowledges nothing.
	mux.HandleFunc("GET /alerts/acknowledge", a.ackLink)
	mux.HandleFunc("POST /alerts/acknowledge", a.ackByLink)

	// The invitation page is open to anyone holding the link: it shows
	// whom the invitation is for and offers a code to that address.
	// Accepting it needs that person signed in.
	mux.HandleFunc("GET /invite", a.invitation)
	mux.Handle("POST /invite", a.signedIn(a.acceptInvitation))

	return nil
}

// request is a signed-in request: the person and what they may do.
type request struct {
	*http.Request
	person userbus.Person
	access sitebus.Access
}

func (r request) ctx() context.Context { return r.Context() }

// signedIn requires a session, reads the person's access once, and hands
// both to h.
func (a app) signedIn(h func(http.ResponseWriter, request)) http.Handler {
	return mid.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := mid.PersonFrom(r.Context())

		access, err := a.Sites.Access(r.Context(), p.ID)
		if err != nil {
			a.fail(w, r, "reading access", err)
			return
		}

		h(w, request{Request: r, person: p, access: access})
	}))
}

func (a app) render(w http.ResponseWriter, r request, status int, name, title string, data any) {
	a.Pages.Render(w, r.Request, status, name, page.View{Title: title, Person: &r.person, Data: data})
}

// answer turns a bus error into a page: the one place the console maps
// sitebus's errors to statuses. ok is false when it wrote one.
func (a app) answer(w http.ResponseWriter, r request, doing string, err error) bool {
	status, msg := http.StatusInternalServerError, ""

	switch {
	case err == nil:
		return true
	case errors.Is(err, sitebus.ErrNotFound), errors.Is(err, userbus.ErrNotFound):
		status, msg = http.StatusNotFound, "There is nothing here, or you don't have access to it."
	case errors.Is(err, sitebus.ErrForbidden):
		status, msg = http.StatusForbidden, "Your role at this site doesn't allow that. Ask one of its admins."
	case errors.Is(err, sitebus.ErrLastAdmin):
		status, msg = http.StatusConflict, "A site keeps at least one admin. Make someone else an admin first, or ask an owner."
	case errors.Is(err, sitebus.ErrNameTaken):
		status, msg = http.StatusConflict, "A site already has that name. Choose another."
	case errors.Is(err, sitebus.ErrWrongPerson):
		status, msg = http.StatusForbidden, "This invitation was sent to another address. Sign out, then sign in with the address it was sent to."
	case errors.Is(err, sitebus.ErrInvalid), errors.Is(err, sentinelbus.ErrInvalid), errors.Is(err, userbus.ErrInvalid), errors.Is(err, alertbus.ErrInvalid),
		errors.Is(err, declaredbus.ErrInvalid), errors.Is(err, proposalbus.ErrInvalid), errors.Is(err, errForm):
		status, msg = http.StatusUnprocessableEntity, invalidMessage(err)
	case errors.Is(err, declaredbus.ErrStale):
		status, msg = http.StatusConflict, "Someone approved a new version of the declared state since this draft was made. Open the declared state again, and make the change on the current version."
	case errors.Is(err, declaredbus.ErrNoDraft):
		status, msg = http.StatusConflict, "There is no draft to approve or discard. Someone may have just approved or discarded it."
	case errors.Is(err, proposalbus.ErrNotWaiting):
		status, msg = http.StatusConflict, "This proposal isn't waiting any more: another admin decided it, or it expired. Reload it to see what came of it."
	case errors.Is(err, proposalbus.ErrOvertaken):
		status, msg = http.StatusConflict, "The sentinel has moved on since this was proposed (another stance started, or the one to stop ended), so the proposal expired rather than apply out of date."
	case errors.Is(err, sentinelbus.ErrNameTaken):
		status, msg = http.StatusConflict, "A sentinel at this site already has that name, or an unused code was made for it. Choose another name."
	default:
		a.fail(w, r.Request, doing, err)
		return false
	}

	a.render(w, r, status, "problem", "Not done", problemView{Message: msg, Back: r.Referer()})
	return false
}

// invalidMessage is the person-facing half of an ErrInvalid: each bus wraps
// it as "invalid: <what to do>".
func invalidMessage(err error) string {
	if _, rest, found := strings.Cut(err.Error(), "invalid: "); found {
		return rest
	}
	return "Something in the form isn't right. Check it and try again."
}

type problemView struct {
	Message string
	Back    string
}

func (a app) fail(w http.ResponseWriter, r *http.Request, doing string, err error) {
	a.Log.Error(doing, "id", web.RequestIDFrom(r.Context()), "err", err)
	http.Error(w, "Something went wrong on our end. Try again in a minute.", http.StatusInternalServerError)
}

// pathID reads a UUID from the path. A malformed one is the same 404 as a
// missing one.
func (a app) pathID(w http.ResponseWriter, r request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		a.answer(w, r, "", sitebus.ErrNotFound)
		return uuid.UUID{}, false
	}
	return id, true
}

func see(w http.ResponseWriter, r request, to string) {
	http.Redirect(w, r.Request, to, http.StatusSeeOther)
}

// Sites ---------------------------------------------------------------

type sitesView struct {
	Sites    []sitebus.Site
	Open     map[uuid.UUID]int
	Drift    map[uuid.UUID]int
	Owner    bool
	Name, TZ string
}

func (a app) sites(w http.ResponseWriter, r request) {
	sites, err := a.Sites.Sites(r.ctx(), r.access)
	if !a.answer(w, r, "listing sites", err) {
		return
	}

	open, err := a.Alerts.OpenCounts(r.ctx(), r.access)
	if !a.answer(w, r, "counting open alerts", err) {
		return
	}

	drift, err := a.Declared.OpenDriftCounts(r.ctx(), r.access)
	if !a.answer(w, r, "counting open drift", err) {
		return
	}

	a.render(w, r, http.StatusOK, "sites", "Sites", sitesView{Sites: sites, Open: open, Drift: drift, Owner: r.access.Owner})
}

func (a app) createSite(w http.ResponseWriter, r request) {
	s, err := a.Sites.CreateSite(r.ctx(), a.Now(), r.person, r.access, sitebus.NewSite{
		Name:     r.PostFormValue("name"),
		TimeZone: r.PostFormValue("time_zone"),
	})
	if !a.answer(w, r, "creating a site", err) {
		return
	}

	see(w, r, "/sites/"+s.ID.String())
}

type siteView struct {
	Site        sitebus.Site
	Sentinels   []sentinelRow
	Profiles    []sentinelbus.Profile
	People      sitebus.People
	Invitations []invitationRow
	Admin       bool
	Owner       bool
	Roles       []sitebus.Role
	Me          uuid.UUID
	Hold        string
	// ClaudeMaySwitch is whether Claude may act at the site directly.
	ClaudeMaySwitch bool
	// Places are the site's places, for walkabouts.
	Places []string
	Alerts []alertbus.Alert
	// Adopt is true when the declared state is ready to be drafted.
	Adopt bool
	// Drift is the site's open drift.
	Drift []declaredbus.Drift
	// Proposals are those waiting for an admin: the inbox.
	Proposals []proposalbus.Proposal
}

type sentinelRow struct {
	sentinelbus.Sentinel
	Status sentinelbus.Status
	// Stance is its live stance; its Kind is zero while it is passive.
	Stance sentinelbus.Stance
}

type invitationRow struct {
	sitebus.Invitation
	State string
}

func (a app) site(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}

	people, err := a.Sites.People(r.ctx(), r.access, id)
	if !a.answer(w, r, "listing people", err) {
		return
	}

	invs, err := a.Sites.Invitations(r.ctx(), r.access, id)
	if !a.answer(w, r, "listing invitations", err) {
		return
	}

	sentinels, err := a.Sentinels.Sentinels(r.ctx(), r.access, id)
	if !a.answer(w, r, "listing sentinels", err) {
		return
	}

	hold, err := a.Sites.Hold(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading the update hold", err) {
		return
	}
	claude, err := a.Sites.ClaudeMaySwitch(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading the site's settings", err) {
		return
	}
	places, err := a.Sites.Places(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading the site's places", err) {
		return
	}

	now := a.Now()

	alerts, err := a.Alerts.Alerts(r.ctx(), now, r.access, id, 200)
	if !a.answer(w, r, "listing alerts", err) {
		return
	}

	drift, err := a.Declared.Drifts(r.ctx(), now, r.access, id, 100)
	if !a.answer(w, r, "listing drift", err) {
		return
	}

	// Offered once the sentinels have reported for a day and nothing is
	// declared or drafted (docs/06, "Adopt, then review").
	adopt := false
	if r.access.CanAdmin(id) {
		cur, err := a.Declared.Current(r.ctx(), r.access, id)
		if !a.answer(w, r, "reading the declared state", err) {
			return
		}
		_, drafted, err := a.Declared.Draft(r.ctx(), r.access, id)
		if !a.answer(w, r, "reading the draft", err) {
			return
		}
		if cur.Number == 0 && !drafted {
			ready, err := a.Declared.Ready(r.ctx(), now, r.access, id)
			if !a.answer(w, r, "reading when sentinels started reporting", err) {
				return
			}
			adopt = ready.Ready
		}
	}

	stances, err := a.Sentinels.LiveStances(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading the site's stances", err) {
		return
	}
	proposals, err := a.Proposals.Proposals(r.ctx(), r.access, id, 50)
	if !a.answer(w, r, "reading the site's proposals", err) {
		return
	}
	sentinelRows := make([]sentinelRow, 0, len(sentinels))
	for _, sn := range sentinels {
		sentinelRows = append(sentinelRows, sentinelRow{Sentinel: sn, Status: sn.Status(now), Stance: stances[sn.ID]})
	}

	rows := make([]invitationRow, 0, len(invs))
	for _, inv := range invs {
		rows = append(rows, invitationRow{Invitation: inv, State: invitationState(inv, now)})
	}

	a.render(w, r, http.StatusOK, "site", s.Name, siteView{
		Site:            s,
		Sentinels:       sentinelRows,
		Profiles:        sentinelbus.Profiles(),
		People:          people,
		Invitations:     rows,
		Admin:           r.access.CanAdmin(id),
		Owner:           r.access.Owner,
		Roles:           []sitebus.Role{sitebus.RoleAdmin, sitebus.RoleViewer},
		Me:              r.person.ID,
		Hold:            hold,
		ClaudeMaySwitch: claude,
		Places:          places,
		Alerts:          openAlerts(alerts),
		Adopt:           adopt,
		Drift:           openDrift(drift),
		Proposals:       waitingProposals(proposals, now),
	})
}

// setHold holds the site's sentinels at a version, or lifts the hold.
func (a app) setHold(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	version := strings.TrimSpace(r.PostFormValue("version"))
	if r.PostFormValue("lift") != "" {
		version = ""
	}
	if !a.answer(w, r, "setting the update hold", a.Sites.SetHold(r.ctx(), a.Now(), r.person, r.access, id, version)) {
		return
	}
	see(w, r, "/sites/"+id.String())
}

// setClaude turns Claude's direct actions at the site on or off.
func (a app) setClaude(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	on := r.PostFormValue("on") == "1"
	if !a.answer(w, r, "changing what Claude may do", a.Sites.SetClaudeMaySwitch(r.ctx(), r.person, r.access, id, on)) {
		return
	}
	see(w, r, "/sites/"+id.String())
}

// checkUpdate asks a sentinel to look for an update now.
func (a app) checkUpdate(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return
	}
	if !a.answer(w, r, "asking a sentinel to check for an update", a.Sentinels.RequestUpdateCheck(r.ctx(), a.Now(), r.person, r.access, siteID, sentinelID)) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String())
}

// stopStance asks a sentinel to end its active stance now.
func (a app) stopStance(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return
	}
	err := a.Sentinels.StopStance(r.ctx(), a.Now(), r.person.Actor(), r.access, siteID, sentinelID, r.PostFormValue("reason"))
	if !a.answer(w, r, "stopping a stance", err) {
		return
	}
	// The walkabout page's End goes back to the walkabout.
	if run, err := uuid.Parse(r.PostFormValue("run")); err == nil {
		see(w, r, "/sites/"+siteID.String()+"/runs/"+run.String())
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String())
}

func invitationState(inv sitebus.Invitation, now time.Time) string {
	switch {
	case !inv.UsedAt.IsZero():
		return "accepted"
	case !inv.WithdrawnAt.IsZero():
		return "withdrawn"
	case !now.Before(inv.ExpiresAt):
		return "expired"
	}
	return "open"
}

func (a app) archiveSite(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	if !a.answer(w, r, "archiving a site", a.Sites.ArchiveSite(r.ctx(), a.Now(), r.person, r.access, id)) {
		return
	}

	see(w, r, "/")
}

// Probe targets --------------------------------------------------------

type probesView struct {
	Site     sitebus.Site
	Settings sitebus.ProbeSettings
	Admin    bool
}

func (a app) probes(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}

	settings, err := a.Sites.Probes(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading probe targets", err) {
		return
	}

	a.render(w, r, http.StatusOK, "probes", "Probe targets", probesView{
		Site: s, Settings: settings, Admin: r.access.CanAdmin(id),
	})
}

// setProbes saves the form, or with reset=1 returns the site to belfry's
// defaults. Each list is one entry per line.
func (a app) setProbes(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	var p *wire.Probes
	if r.PostFormValue("reset") == "" {
		p = &wire.Probes{
			DNSName: r.PostFormValue("dns_name"),
			DNS:     lines(r.PostFormValue("dns")),
			DoT:     lines(r.PostFormValue("dot")),
			HTTP:    lines(r.PostFormValue("http")),
			NTP:     lines(r.PostFormValue("ntp")),
		}
	}

	if !a.answer(w, r, "changing probe targets", a.Sites.SetProbes(r.ctx(), a.Now(), r.person, r.access, id, p)) {
		return
	}

	see(w, r, "/sites/"+id.String()+"/probes")
}

// lines splits a textarea into its lines; the bus trims them and drops the
// blank ones.
func lines(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

// Sentinels ----------------------------------------------------------------

type enrolmentView struct {
	Site    sitebus.Site
	Name    string
	Code    string
	Hub     string
	Expires time.Time
}

// addSentinel makes an enrolment code and shows it once. It is not stored
// anywhere it could be shown again: reloading makes a new one.
func (a app) addSentinel(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}

	profile, err := sentinelbus.ParseProfile(r.PostFormValue("profile"))
	if err != nil {
		a.answer(w, r, "", fmt.Errorf("%w: choose the sentinel's hardware profile", sentinelbus.ErrInvalid))
		return
	}

	code, c, err := a.Sentinels.NewEnrolmentCode(r.ctx(), a.Now(), r.person, r.access, id, r.PostFormValue("name"), profile)
	if !a.answer(w, r, "making an enrolment code", err) {
		return
	}

	hub := a.BaseURL
	if u, err := url.Parse(a.BaseURL); err == nil {
		hub = u.Host
	}

	a.render(w, r, http.StatusOK, "enrolment", "Add a sentinel", enrolmentView{
		Site: s, Name: c.Name, Code: code, Hub: hub, Expires: c.ExpiresAt,
	})
}

type sentinelView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Status   sentinelbus.Status
	Admin    bool
	Now      time.Time

	// Stance is its live stance, when HasStance.
	Stance    sentinelbus.Stance
	HasStance bool

	// Runs are its newest test runs; Walk is the walkabout running now,
	// whose page is the phone's remote.
	Runs []runRow
	Walk string

	Links   []linkRow
	Ports   []portRow
	Scan    sentinelbus.Scan
	APs     table
	Metrics []sentinelbus.Metric
	Events  []eventRow
	Logs    []sentinelbus.LogLine
}

type linkRow struct {
	sentinelbus.Link
	Fields []field
}

// portRow is a wired interface's newest minute of port listen, read from
// what the sentinel sent. Its text is observed, and shown escaped.
type portRow struct {
	sentinelbus.Port
	Heard wire.PortHeard
}

type eventRow struct {
	sentinelbus.Event
	Body string
}

func (a app) sentinel(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return
	}

	site, err := a.Sites.Site(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading a site", err) {
		return
	}

	s, err := a.Sentinels.Sentinel(r.ctx(), r.access, siteID, sentinelID)
	if !a.answer(w, r, "reading a sentinel", err) {
		return
	}

	now := a.Now()
	rep, err := a.Sentinels.Report(r.ctx(), now, s)
	if !a.answer(w, r, "reading a sentinel's reports", err) {
		return
	}

	v := sentinelView{
		Site: site, Sentinel: s, Status: s.Status(now), Admin: r.access.CanAdmin(siteID), Now: now,
		Scan: rep.Scan, APs: tabulate(rep.Scan.APs), Metrics: rep.Metrics, Logs: rep.Logs,
	}
	v.Stance, v.HasStance, err = a.Sentinels.LiveStance(r.ctx(), r.access, siteID, sentinelID)
	if !a.answer(w, r, "reading a sentinel's stance", err) {
		return
	}
	runs, err := a.Sentinels.TestRuns(r.ctx(), r.access, siteID, sentinelID, 10)
	if !a.answer(w, r, "reading a sentinel's test runs", err) {
		return
	}
	v.Runs = runRows(runs)
	for _, run := range runs {
		if run.Kind == wire.StanceWalkabout && run.State() == "running" {
			v.Walk = run.ID.String()
		}
	}
	for _, l := range rep.Links {
		v.Links = append(v.Links, linkRow{Link: l, Fields: fields(l.State)})
	}
	for _, p := range rep.Ports {
		row := portRow{Port: p}
		if json.Unmarshal(p.Heard, &row.Heard) != nil {
			continue
		}
		v.Ports = append(v.Ports, row)
	}
	for _, e := range rep.Events {
		v.Events = append(v.Events, eventRow{Event: e, Body: compact(e.Body)})
	}

	a.render(w, r, http.StatusOK, "sentinel", s.Name, v)
}

// removeView is the page that asks a person to confirm retiring or
// uninstalling a sentinel; Action is which.
type removeView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Action   string
}

// confirmRemove asks before action, retire or uninstall: either one can't
// be undone from the console, and the buttons that lead here sit beside
// ones that are harmless.
func (a app) confirmRemove(action string) func(http.ResponseWriter, request) {
	return func(w http.ResponseWriter, r request) {
		siteID, ok := a.pathID(w, r, "site")
		if !ok {
			return
		}
		sentinelID, ok := a.pathID(w, r, "sentinel")
		if !ok {
			return
		}

		site, err := a.Sites.Site(r.ctx(), r.access, siteID)
		if !a.answer(w, r, "reading a site", err) {
			return
		}
		s, err := a.Sentinels.Sentinel(r.ctx(), r.access, siteID, sentinelID)
		switch {
		case !a.answer(w, r, "reading a sentinel", err):
			return
		case !r.access.CanAdmin(siteID):
			a.answer(w, r, "", sitebus.ErrForbidden)
			return
		case !s.RetiredAt.IsZero():
			see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String())
			return
		}

		title := "Retire " + s.Name
		if action == "uninstall" {
			title = "Uninstall " + s.Name
		}
		a.render(w, r, http.StatusOK, "remove", title, removeView{Site: site, Sentinel: s, Action: action})
	}
}

// removeTarget reads the sentinel a removal is for, and sends a form that
// wasn't sent from the confirmation page back to it.
func (a app) removeTarget(w http.ResponseWriter, r request, action string) (siteID, sentinelID uuid.UUID, ok bool) {
	if siteID, ok = a.pathID(w, r, "site"); !ok {
		return
	}
	if sentinelID, ok = a.pathID(w, r, "sentinel"); !ok {
		return
	}
	if r.PostFormValue("confirmed") != "yes" {
		see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String()+"/"+action)
		return siteID, sentinelID, false
	}
	return siteID, sentinelID, true
}

func (a app) retireSentinel(w http.ResponseWriter, r request) {
	siteID, sentinelID, ok := a.removeTarget(w, r, "retire")
	if !ok {
		return
	}
	if !a.answer(w, r, "retiring a sentinel", a.Sentinels.Retire(r.ctx(), a.Now(), r.person, r.access, siteID, sentinelID)) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String())
}

func (a app) uninstallSentinel(w http.ResponseWriter, r request) {
	siteID, sentinelID, ok := a.removeTarget(w, r, "uninstall")
	if !ok {
		return
	}
	if !a.answer(w, r, "asking a sentinel to uninstall", a.Sentinels.RequestUninstall(r.ctx(), a.Now(), r.person, r.access, siteID, sentinelID)) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String())
}

// People and invitations -------------------------------------------------

func (a app) invite(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}

	role, err := sitebus.ParseRole(r.PostFormValue("role"))
	if err != nil {
		a.answer(w, r, "", fmt.Errorf("%w: choose admin or viewer", sitebus.ErrInvalid))
		return
	}

	inv, token, err := a.Sites.Invite(r.ctx(), a.Now(), r.person, r.access, id, r.PostFormValue("email"), role)
	if !a.answer(w, r, "inviting", err) {
		return
	}

	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}

	a.sendInvitation(r, inv, s, token)
	see(w, r, "/sites/"+id.String())
}

// sendInvitation mails the link. A failure is logged and not shown: the
// invitation stands, the page lists it, and an admin can withdraw it and
// send another.
func (a app) sendInvitation(r request, inv sitebus.Invitation, s sitebus.Site, token string) {
	link := a.BaseURL + "/invite?" + url.Values{"token": {token}}.Encode()

	what := "view"
	if inv.Role == sitebus.RoleAdmin {
		what = "administer"
	}

	text := r.person.Label() + " invited you to " + what + " the site " + s.Name + " in belfry.\r\n\r\n" +
		"To accept, follow this link within 7 days and sign in as " + inv.Email + ":\r\n\r\n" +
		link + "\r\n\r\n" +
		"The link works once. If you weren't expecting this, ignore this message and nothing will change.\r\n"

	err := a.Mail.Send(r.ctx(), mail.Message{
		To:      inv.Email,
		Subject: "You're invited to " + s.Name + " in belfry",
		Text:    text,
	})
	if err != nil {
		a.Log.Error("an invitation could not be sent",
			"id", web.RequestIDFrom(r.ctx()), "invitation", inv.ID.String(), "err", err)
	}
}

func (a app) withdraw(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	invID, ok := a.pathID(w, r, "inv")
	if !ok {
		return
	}

	if !a.answer(w, r, "withdrawing an invitation", a.Sites.WithdrawInvitation(r.ctx(), a.Now(), r.person, r.access, siteID, invID)) {
		return
	}

	see(w, r, "/sites/"+siteID.String())
}

func (a app) changeRole(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	personID, ok := a.pathID(w, r, "person")
	if !ok {
		return
	}

	role, err := sitebus.ParseRole(r.PostFormValue("role"))
	if err != nil {
		a.answer(w, r, "", fmt.Errorf("%w: choose admin or viewer", sitebus.ErrInvalid))
		return
	}

	if !a.answer(w, r, "changing a role", a.Sites.ChangeRole(r.ctx(), a.Now(), r.person, r.access, siteID, personID, role)) {
		return
	}

	see(w, r, "/sites/"+siteID.String())
}

func (a app) removeMember(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	personID, ok := a.pathID(w, r, "person")
	if !ok {
		return
	}

	if !a.answer(w, r, "removing a member", a.Sites.Revoke(r.ctx(), a.Now(), r.person, r.access, siteID, personID)) {
		return
	}

	// Someone who removed themselves can no longer see the site.
	to := "/sites/" + siteID.String()
	if personID == r.person.ID {
		to = "/"
	}
	see(w, r, to)
}

// The invitation link ------------------------------------------------------

type invitationView struct {
	Token    string
	Email    string
	Role     sitebus.Role
	SiteName string
	SignedIn bool
	Mismatch bool
	Next     string
}

func (a app) invitation(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")

	inv, s, err := a.Sites.Invitation(r.Context(), a.Now(), token)
	switch {
	case errors.Is(err, sitebus.ErrNotFound):
		a.Pages.Render(w, r, http.StatusNotFound, "problem", page.View{Title: "Invitation", Data: problemView{
			Message: "This invitation link has been used, withdrawn or has expired. Ask the admin who sent it for a new one.",
		}})
		return
	case err != nil:
		a.fail(w, r, "reading an invitation", err)
		return
	}

	v := page.View{Title: "Invitation", Data: invitationView{
		Token:    token,
		Email:    inv.Email,
		Role:     inv.Role,
		SiteName: s.Name,
		Next:     "/invite?" + url.Values{"token": {token}}.Encode(),
	}}

	if p, ok := mid.PersonFrom(r.Context()); ok {
		data := v.Data.(invitationView)
		data.SignedIn, data.Mismatch = true, !strings.EqualFold(p.Email, inv.Email)
		v.Data, v.Person = data, &p
	}

	a.Pages.Render(w, r, http.StatusOK, "invitation", v)
}

func (a app) acceptInvitation(w http.ResponseWriter, r request) {
	s, err := a.Sites.AcceptInvitation(r.ctx(), a.Now(), r.person, r.PostFormValue("token"))
	if !a.answer(w, r, "accepting an invitation", err) {
		return
	}

	see(w, r, "/sites/"+s.ID.String())
}

// The audit log ----------------------------------------------------------

type auditView struct {
	Entries  []auditRow
	Sites    []sitebus.Site
	Verbs    []auditbus.Verb
	SiteID   string
	Verb     string
	NextPage string
}

type auditRow struct {
	auditbus.Entry
	SiteName string
}

// audit lists the entries the person may see: every site's for an owner,
// otherwise only those of the sites they hold a role at (docs/03).
func (a app) audit(w http.ResponseWriter, r request) {
	q := r.URL.Query()
	f := auditbus.Filter{Sites: r.access.Sites(), Limit: auditbus.DefaultLimit}

	if raw := q.Get("site"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil || !r.access.CanView(id) {
			a.answer(w, r, "", sitebus.ErrNotFound)
			return
		}
		f.SiteID = id
	}
	if raw := q.Get("verb"); raw != "" {
		v, err := auditbus.ParseVerb(raw)
		if err != nil {
			a.answer(w, r, "", fmt.Errorf("%w: that is not one of the audit log's verbs", sitebus.ErrInvalid))
			return
		}
		f.Verb = v
	}
	if raw := q.Get("before"); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			a.answer(w, r, "", fmt.Errorf("%w: that page of the audit log doesn't exist", sitebus.ErrInvalid))
			return
		}
		f.Before = t
	}

	// A person with no role anywhere sees nothing, rather than everything:
	// an empty Sites would narrow nothing.
	var entries []auditbus.Entry
	if f.Sites == nil || len(f.Sites) > 0 {
		var err error
		if entries, err = a.Audit.List(r.ctx(), f); err != nil {
			a.fail(w, r.Request, "listing the audit log", err)
			return
		}
	}

	sites, err := a.Sites.Sites(r.ctx(), r.access)
	if !a.answer(w, r, "listing sites", err) {
		return
	}
	names := make(map[uuid.UUID]string, len(sites))
	for _, s := range sites {
		names[s.ID] = s.Name
	}

	rows := make([]auditRow, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, auditRow{Entry: e, SiteName: names[e.SiteID]})
	}

	v := auditView{Entries: rows, Sites: sites, Verbs: auditbus.Verbs(), SiteID: q.Get("site"), Verb: q.Get("verb")}
	if len(entries) == f.Limit {
		next := url.Values{"before": {entries[len(entries)-1].At.Format(time.RFC3339Nano)}}
		if v.SiteID != "" {
			next.Set("site", v.SiteID)
		}
		if v.Verb != "" {
			next.Set("verb", v.Verb)
		}
		v.NextPage = "/audit?" + next.Encode()
	}

	a.render(w, r, http.StatusOK, "audit", "Audit log", v)
}
