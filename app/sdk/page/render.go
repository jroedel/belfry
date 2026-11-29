package page

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/web"
)

//go:embed layout
var layout embed.FS

// View is what every page is rendered with: the layout reads Title and
// Person, and the page's own template reads Data.
type View struct {
	Title  string
	Person *userbus.Person
	Data   any
}

// Renderer holds every page, each its own template set: the layout cloned,
// with the page's "content" defined in it. Parsed once at startup, so a
// broken template is a startup failure rather than a 500 in front of a
// person.
type Renderer struct {
	log   *slog.Logger
	base  *template.Template
	pages map[string]*template.Template
}

// NewRenderer parses the layout.
func NewRenderer(log *slog.Logger) (*Renderer, error) {
	base, err := template.ParseFS(layout, "layout/layout.html")
	if err != nil {
		return nil, err
	}

	return &Renderer{log: log, base: base, pages: map[string]*template.Template{}}, nil
}

// Add parses file from fsys as the page called name. The file defines
// "content".
func (r *Renderer) Add(name string, fsys fs.FS, file string) error {
	t, err := r.base.Clone()
	if err != nil {
		return err
	}

	if _, err := t.ParseFS(fsys, file); err != nil {
		return err
	}

	r.pages[name] = t
	return nil
}

// Render writes the page called name with status. It renders into a buffer
// first, so a template that fails halfway is a clean 500 rather than half a
// page.
func (r *Renderer) Render(w http.ResponseWriter, req *http.Request, status int, name string, v View) {
	t, ok := r.pages[name]
	if !ok {
		r.log.Error("no such page", "page", name)
		http.Error(w, "Something went wrong on our end.", http.StatusInternalServerError)
		return
	}

	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", v); err != nil {
		r.log.Error("rendering", "id", web.RequestIDFrom(req.Context()), "page", name, "err", err)
		http.Error(w, "Something went wrong on our end.", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	buf.WriteTo(w)
}

// Fragment writes one template of the page called name, without the
// layout: the live part of a page that live.js fetches again every few
// seconds. The block is rendered with data alone, as the page renders it.
func (r *Renderer) Fragment(w http.ResponseWriter, req *http.Request, name, block string, data any) {
	t, ok := r.pages[name]
	if !ok {
		r.log.Error("no such page", "page", name)
		http.Error(w, "Something went wrong on our end.", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, block, data); err != nil {
		r.log.Error("rendering", "id", web.RequestIDFrom(req.Context()), "page", name, "block", block, "err", err)
		http.Error(w, "Something went wrong on our end.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	buf.WriteTo(w)
}

// Static serves the console's stylesheet, and the one script that keeps
// a page's live parts current.
func Static(mux *http.ServeMux) {
	mux.HandleFunc("GET /console.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, layout, "layout/console.css")
	})
	mux.HandleFunc("GET /live.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, layout, "layout/live.js")
	})
}
