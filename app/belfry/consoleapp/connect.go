package consoleapp

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/wire"
)

// Switching a sentinel's stance from the console (docs/09): for now a
// connect, to one of the site's declared networks. The rules are
// sentinelbus's, which Claude's connect_sentinel meets too; this page
// offers only what they allow, and shows the bus's sentence when a choice
// isn't.

type connectView struct {
	Site     sitebus.Site
	Sentinel sentinelbus.Sentinel
	Networks []networkChoice
	// Radios are the sentinel's Wi-Fi interfaces, as it last said; empty
	// until it has said, when the sentinel picks one itself.
	Radios []string
	// VLANs are the VLANs the declared state names on the sentinel's
	// trunks, which a connect via vlan joins.
	VLANs []declaredbus.VLAN
	// Stance is the stance a connect would replace, when HasStance.
	Stance    sentinelbus.Stance
	HasStance bool
}

type networkChoice struct {
	SSID     string
	Security string
	Bands    []string
	// Open is a network that takes no password; Saved one whose password
	// the site has saved. A connect needs one or the other.
	Open, Saved bool
}

func (n networkChoice) Usable() bool { return n.Open || n.Saved }

func (a app) connectForm(w http.ResponseWriter, r request) {
	v, ok := a.connectChoices(w, r)
	if !ok {
		return
	}
	a.render(w, r, http.StatusOK, "connect", "Switch "+v.Sentinel.Name+"'s stance", v)
}

// connectChoices is what a form that joins a network offers: the site's
// declared networks a sentinel can join, and the sentinel's radios. Only
// for the site's admins.
func (a app) connectChoices(w http.ResponseWriter, r request) (connectView, bool) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return connectView{}, false
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return connectView{}, false
	}
	if !r.access.CanAdmin(siteID) {
		a.answer(w, r, "switching a stance", sitebus.ErrForbidden)
		return connectView{}, false
	}

	site, err := a.Sites.Site(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading a site", err) {
		return connectView{}, false
	}
	s, err := a.Sentinels.Sentinel(r.ctx(), r.access, siteID, sentinelID)
	if !a.answer(w, r, "reading a sentinel", err) {
		return connectView{}, false
	}
	cur, err := a.Declared.Current(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading the declared state", err) {
		return connectView{}, false
	}
	saved, err := a.Sites.WiFiPasswords(r.ctx(), r.access, siteID)
	if !a.answer(w, r, "reading Wi-Fi passwords", err) {
		return connectView{}, false
	}
	st, live, err := a.Sentinels.LiveStance(r.ctx(), r.access, siteID, sentinelID)
	if !a.answer(w, r, "reading the stance", err) {
		return connectView{}, false
	}

	v := connectView{Site: site, Sentinel: s, Stance: st, HasStance: live}
	for _, n := range cur.Doc.Networks {
		if n.SSID == "" || strings.Contains(n.Security, "enterprise") {
			continue
		}
		v.Networks = append(v.Networks, networkChoice{
			SSID: n.SSID, Security: n.Security, Bands: n.Bands,
			Open:  n.Security == "open" || n.Security == "owe",
			Saved: slices.ContainsFunc(saved, func(p sitebus.SavedPassword) bool { return p.SSID == n.SSID }),
		})
	}
	for _, c := range s.Capabilities {
		if c.Wireless {
			v.Radios = append(v.Radios, c.Iface)
		}
	}
	for _, vl := range cur.Doc.VLANs {
		if vl.Sentinel == s.ID {
			v.VLANs = append(v.VLANs, vl)
		}
	}
	return v, true
}

// connect starts the form's connect stance.
func (a app) connect(w http.ResponseWriter, r request) {
	siteID, ok := a.pathID(w, r, "site")
	if !ok {
		return
	}
	sentinelID, ok := a.pathID(w, r, "sentinel")
	if !ok {
		return
	}

	minutes, err := strconv.Atoi(cmp.Or(strings.TrimSpace(r.PostFormValue("minutes")), "30"))
	if err != nil {
		a.answer(w, r, "switching a stance", fmt.Errorf("%w: the duration is a number of minutes", errForm))
		return
	}
	p := wire.ConnectParams{
		Network: r.PostFormValue("network"), Iface: r.PostFormValue("iface"), Band: r.PostFormValue("band"),
		Security: r.PostFormValue("security"), PMF: r.PostFormValue("pmf"), MAC: r.PostFormValue("mac"),
		Path: r.PostFormValue("path"),
	}
	// A VLAN is offered in the network list as vlan:<trunk>:<id>.
	if rest, ok := strings.CutPrefix(p.Network, "vlan:"); ok {
		trunk, id, _ := strings.Cut(rest, ":")
		n, err := strconv.Atoi(id)
		if err != nil {
			a.answer(w, r, "switching a stance", fmt.Errorf("%w: choose the VLAN again", errForm))
			return
		}
		p = wire.ConnectParams{Via: "vlan", Iface: trunk, VLAN: n, Path: p.Path}
	}
	for b := range strings.FieldsFuncSeq(r.PostFormValue("bssids"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' }) {
		p.BSSIDs = append(p.BSSIDs, b)
	}
	switch r.PostFormValue("fast_roaming") {
	case "on":
		p.FT = new(true)
	case "off":
		p.FT = new(false)
	}

	_, err = a.Sentinels.Connect(r.ctx(), a.Now(), r.person.Actor(), r.access, siteID, sentinelID, sentinelbus.ConnectRequest{
		Params: p, For: time.Duration(minutes) * time.Minute, Reason: r.PostFormValue("reason"),
	})
	if !a.answer(w, r, "switching a stance", err) {
		return
	}
	see(w, r, "/sites/"+siteID.String()+"/sentinels/"+sentinelID.String())
}
