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
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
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
	Proposals *proposalbus.Business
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
// see. actor is how a change it makes is audited: Claude, through the
// key, on the person's behalf (docs/03). A script with a key is audited
// the same way, because it sees and does exactly what Claude would.
type caller struct {
	person userbus.Person
	access sitebus.Access
	actor  auditbus.Actor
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
	register(mux, server, a, testRuns)
	register(mux, server, a, getTestRun)
	register(mux, server, a, proposalsTool)

	// The tools that act (act.go).
	registerActing(mux, server, a, connectSentinel)
	registerActing(mux, server, a, checkNow)
	registerActing(mux, server, a, scanNow)
	registerActing(mux, server, a, stopStance)
	registerActing(mux, server, a, joinLoop)

	// Proposing changes nothing until an admin approves, but it writes:
	// a proposal, in the person's name.
	registerActing(mux, server, a, proposeStance)
	registerActing(mux, server, a, proposeStop)
	registerActing(mux, server, a, proposeDeclaredChange)
	registerActing(mux, server, a, proposeSettings)
	registerActing(mux, server, a, proposePlaces)

	// Stateless, with plain JSON answers: every tool is one request and one
	// answer, and nothing about a conversation is kept between calls, so
	// there is no session to lose when belfry restarts for a deploy.
	mux.Handle("/mcp", waits(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: cfg.Log})))

	return nil
}

// register serves t, a tool that only reads, as an MCP tool and as POST
// /api/v1/<name>.
func register[In, Out any](mux *http.ServeMux, server *mcp.Server, a app, t tool[In, Out]) {
	serve(mux, server, a, t, &mcp.ToolAnnotations{ReadOnlyHint: true})
}

// registerActing serves t, a tool that changes what a sentinel does. It
// is not read-only, so a client asks its person before Claude calls it
// unless they have allowed it. Not destructive: everything it starts ends
// by itself. Nor idempotent: calling it twice switches twice.
func registerActing[In, Out any](mux *http.ServeMux, server *mcp.Server, a app, t tool[In, Out]) {
	no := false
	serve(mux, server, a, t, &mcp.ToolAnnotations{DestructiveHint: &no, OpenWorldHint: &no})
}

// waits gives a request that may wait for a sentinel the time to answer:
// the server's write timeout (foundation/web) is shorter than an acting
// tool's wait. Only /mcp and the API's tools get it, both behind a key,
// so an unknown client can't hold a connection this long. Every /mcp
// request gets it, as which tool it calls is in its body.
func waits(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(connectWait + 20*time.Second))
		next.ServeHTTP(w, r)
	})
}

func serve[In, Out any](mux *http.ServeMux, server *mcp.Server, a app, t tool[In, Out], hints *mcp.ToolAnnotations) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        t.name,
		Description: t.description,
		Annotations: hints,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		var zero Out
		c, err := a.caller(ctx)
		if err != nil {
			return nil, zero, err
		}
		out, err := t.call(ctx, a, c, in)
		return nil, out, toolError(err)
	})

	mux.Handle("POST /api/v1/"+t.name, waits(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		case errors.Is(err, errInvalid), errors.Is(err, sentinelbus.ErrInvalid), errors.Is(err, proposalbus.ErrInvalid),
			errors.Is(err, declaredbus.ErrInvalid), errors.Is(err, sitebus.ErrInvalid):
			problem(w, http.StatusBadRequest, toolError(err).Error())
			return
		case errors.Is(err, sitebus.ErrForbidden):
			problem(w, http.StatusForbidden, toolError(err).Error())
			return
		case errors.Is(err, sentinelbus.ErrBusy):
			problem(w, http.StatusConflict, toolError(err).Error())
			return
		case errors.Is(err, sentinelbus.ErrRateLimited):
			problem(w, http.StatusTooManyRequests, toolError(err).Error())
			return
		case err != nil:
			a.Log.Error("a tool failed", "tool", t.name, "id", web.RequestIDFrom(r.Context()), "err", err)
			problem(w, http.StatusInternalServerError, "belfry failed to answer. Try again in a minute.")
			return
		}

		answer(w, http.StatusOK, out)
	})))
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
	actor := auditbus.Actor{Kind: auditbus.ActorClaude, OnBehalfOf: p.ID.String(), Label: p.Label()}
	if k, ok := mid.KeyFrom(ctx); ok {
		actor.ID = k.ID.String()
	}
	return caller{person: p, access: access, actor: actor}, nil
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
	case errors.Is(err, errInvalid), errors.Is(err, sentinelbus.ErrInvalid), errors.Is(err, proposalbus.ErrInvalid),
		errors.Is(err, declaredbus.ErrInvalid), errors.Is(err, sitebus.ErrInvalid):
		return message(invalidMessage(err))
	case errors.Is(err, sitebus.ErrForbidden):
		if _, why, found := strings.Cut(err.Error(), sitebus.ErrForbidden.Error()+": "); found {
			return message(why)
		}
		return message("Only the site's admins can do that, and the person this key belongs to isn't one here.")
	case errors.Is(err, sentinelbus.ErrBusy), errors.Is(err, sentinelbus.ErrRateLimited):
		if be, ok := errors.AsType[*sentinelbus.BusyError](err); ok {
			return message(be.Error())
		}
		_, why, _ := strings.Cut(err.Error(), sentinelbus.ErrRateLimited.Error()+": ")
		return message(why)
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
