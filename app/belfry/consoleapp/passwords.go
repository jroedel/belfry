package consoleapp

import (
	"net/http"

	"github.com/jroedel/belfry/business/domain/sitebus"
)

// The site's saved Wi-Fi passwords (docs/09, "Settings"): names only. A
// password is typed once, can be replaced or removed, and is never shown
// again, here or anywhere.

type passwordsView struct {
	Site      sitebus.Site
	Passwords []sitebus.SavedPassword
	Admin     bool
	// CanSave is false while belfry has no key to encrypt them with.
	CanSave bool
}

func (a app) passwords(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	s, err := a.Sites.Site(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading a site", err) {
		return
	}
	list, err := a.Sites.WiFiPasswords(r.ctx(), r.access, id)
	if !a.answer(w, r, "reading Wi-Fi passwords", err) {
		return
	}
	a.render(w, r, http.StatusOK, "passwords", "Wi-Fi passwords", passwordsView{
		Site: s, Passwords: list, Admin: r.access.CanAdmin(id), CanSave: a.Sites.CanSavePasswords(),
	})
}

// setPassword saves the form's password for its network, or with remove=1
// forgets the network's password.
func (a app) setPassword(w http.ResponseWriter, r request) {
	id, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	ssid := r.PostFormValue("ssid")

	var err error
	if r.PostFormValue("remove") != "" {
		err = a.Sites.RemoveWiFiPassword(r.ctx(), r.person, r.access, id, ssid)
	} else {
		err = a.Sites.SetWiFiPassword(r.ctx(), a.Now(), r.person, r.access, id, ssid, r.PostFormValue("password"))
	}
	if !a.answer(w, r, "changing a Wi-Fi password", err) {
		return
	}
	see(w, r, "/sites/"+id.String()+"/passwords")
}
