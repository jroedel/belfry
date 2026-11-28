// Package homeapp answers /: the signed-in person's start page. Someone who
// is not signed in is sent to the sign-in page.
//
// It replaced the holding page the skeleton served. Sites, people and the
// audit log take over this page as they arrive (docs/09, "The screens").
package homeapp

import (
	"embed"
	"net/http"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/app/sdk/page"
)

//go:embed templates
var templates embed.FS

// Routes adds / to mux.
//
// "GET /{$}" matches / and nothing below it, so a mistyped address is the
// mux's 404 rather than this page under another name.
func Routes(mux *http.ServeMux, pages *page.Renderer) error {
	if err := pages.Add("home", templates, "templates/home.html"); err != nil {
		return err
	}

	mux.Handle("GET /{$}", mid.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := mid.PersonFrom(r.Context())
		pages.Render(w, r, http.StatusOK, "home", page.View{Person: &p})
	})))

	return nil
}
