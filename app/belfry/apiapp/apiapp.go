// Package apiapp is belfry's JSON API and its MCP server (docs/08).
//
// Each tool is written once, as a function from a caller and an input to an
// output, and served twice: as POST /api/v1/<tool> with the input as the
// body, and as an MCP tool at /mcp. So MCP can never do what the API
// doesn't allow (docs/08, "The connection"): they are the same call. Both
// sit behind an MCP key, which makes the caller a person, and every answer
// is what that person may see.
//
// The two are one package, not an apiapp and an mcpapp, because an app
// package never imports another (belfry-architecture), and the tools are
// the API.
package apiapp

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/build"
	"github.com/jroedel/belfry/foundation/web"
)

// maxInput caps a JSON API request's body: a tool's input is a few ids and
// times.
const maxInput = 16 << 10

// Config is what the API needs.
type Config struct {
	Log       *slog.Logger
	Sites     *sitebus.Business
	Sentinels *sentinelbus.Business
	Alerts    *alertbus.Business
	Declared  *declaredbus.Business
	Audit     *auditbus.Business

	// BaseURL is belfry's public address, for the console links in every
	// answer.
	BaseURL string

	// Now is the clock; time.Now outside tests.
	Now func() time.Time
}

type app struct {
	Config
	base *url.URL
}

// caller is who is asking: the person whose key it is, and what they may
// see.
type caller struct {
	person userbus.Person
	access sitebus.Access
}

// tool is one of the tools, typed: its input, its output, and the call.
type tool[In, Out any] struct {
	name, description string
	call              func(context.Context, app, caller, In) (Out, error)
}

// Routes adds /mcp and /api/v1/<tool> to mux. Both expect mid.Bearer in
// front of them, which puts the key's person in the request's context.
func Routes(mux *http.ServeMux, cfg Config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return err
	}
	a := app{Config: cfg, base: base}

	server := mcp.NewServer(&mcp.Implementation{Name: "belfry", Version: build.Commit()}, &mcp.ServerOptions{
		Instructions: instructions,
	})

	register(mux, server, a, listSites)
	register(mux, server, a, siteStatus)
	register(mux, server, a, listSentinels)
	register(mux, server, a, getSentinel)
	register(mux, server, a, linkHistory)
	register(mux, server, a, observations)
	register(mux, server, a, events)
	register(mux, server, a, logLines)
	register(mux, server, a, scans)
	register(mux, server, a, alertsTool)
	register(mux, server, a, declaredState)
	register(mux, server, a, driftTool)
	register(mux, server, a, auditLog)

	// Stateless, with plain JSON answers: every tool is one request and one
	// answer, and nothing about a conversation is kept between calls, so
	// there is no session to lose when belfry restarts for a deploy.
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: cfg.Log}))

	return nil
}

// register serves t as an MCP tool and as POST /api/v1/<name>.
func register[In, Out any](mux *http.ServeMux, server *mcp.Server, a app, t tool[In, Out]) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        t.name,
		Description: t.description,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		var zero Out
		c, err := a.caller(ctx)
		if err != nil {
			return nil, zero, err
		}
		out, err := t.call(ctx, a, c, in)
		return nil, out, toolError(err)
	})

	mux.HandleFunc("POST /api/v1/"+t.name, func(w http.ResponseWriter, r *http.Request) {
		var in In
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInput))
		if err != nil {
			problem(w, http.StatusRequestEntityTooLarge, "The input is larger than a tool takes.")
			return
		}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &in); err != nil {
				problem(w, http.StatusBadRequest, "The input is not the JSON this tool takes: "+err.Error())
				return
			}
		}

		c, err := a.caller(r.Context())
		if err != nil {
			a.Log.Error("reading a caller's access", "id", web.RequestIDFrom(r.Context()), "err", err)
			problem(w, http.StatusInternalServerError, "belfry failed to read your access. Try again in a minute.")
			return
		}

		out, err := t.call(r.Context(), a, c, in)
		switch {
		case errors.Is(err, sitebus.ErrNotFound):
			problem(w, http.StatusNotFound, notFound)
			return
		case errors.Is(err, errInvalid), errors.Is(err, sentinelbus.ErrInvalid):
			problem(w, http.StatusBadRequest, toolError(err).Error())
			return
		case err != nil:
			a.Log.Error("a tool failed", "tool", t.name, "id", web.RequestIDFrom(r.Context()), "err", err)
			problem(w, http.StatusInternalServerError, "belfry failed to answer. Try again in a minute.")
			return
		}

		answer(w, http.StatusOK, out)
	})
}

// caller is the key's person and their access, read on every call so a
// role taken away an hour ago is gone now.
func (a app) caller(ctx context.Context) (caller, error) {
	p, ok := mid.PersonFrom(ctx)
	if !ok {
		// mid.Bearer stands in front of every route; reaching here without
		// a person is a wiring mistake, not a visitor's.
		return caller{}, errors.New("no person in the request: the key middleware is missing")
	}
	access, err := a.Sites.Access(ctx, p.ID)
	if err != nil {
		return caller{}, err
	}
	return caller{person: p, access: access}, nil
}

const notFound = "There is no such site or sentinel, or the person this key belongs to can't see it."

// message is an error that is a sentence for the caller, not a Go error
// string: an MCP client shows it to Claude as it is.
type message string

func (m message) Error() string { return string(m) }

// toolError is the sentence a tool's caller gets: the bus's own for input
// it can correct, one plain sentence for something not found, and the
// error unchanged otherwise.
func toolError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sitebus.ErrNotFound):
		return message(notFound)
	case errors.Is(err, errInvalid), errors.Is(err, sentinelbus.ErrInvalid):
		return message(invalidMessage(err))
	}
	return err
}

func answer(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "the answer could not be written", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(body)
}

func problem(w http.ResponseWriter, status int, msg string) {
	answer(w, status, map[string]string{"message": msg})
}
