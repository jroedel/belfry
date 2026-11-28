package consoleapp

import (
	"net/http"
	"net/url"

	"github.com/jroedel/belfry/business/domain/userbus"
)

// The person's own page (docs/03): who they are, and their MCP keys.

type meView struct {
	Keys []userbus.Key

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

	mcp := a.BaseURL + "/mcp"
	if u, err := url.Parse(a.BaseURL); err == nil {
		mcp = u.JoinPath("mcp").String()
	}

	a.render(w, r, http.StatusOK, "me", "You", meView{Keys: keys, NewKey: newKey, NewName: newName, MCP: mcp})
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
