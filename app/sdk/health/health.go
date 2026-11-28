// Package health answers whether this process is fit to serve. Copied from
// sum-app, with reconcile-checks' schema check.
package health

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// Handler answers "ok <commit>" when ready says belfry can serve, and
// "unhealthy <commit>" with a 503 when it cannot.
//
// The commit is the reason for the body. The deploy compares it with the
// commit it meant to ship: a deploy whose new process failed to start, while
// an old one kept answering, would otherwise pass every check against old
// code. A commit hash of a public repository tells a stranger nothing they
// could not read on GitHub.
//
// ready re-checks the schema on every call rather than pinging (CLAUDE.md,
// "When there is a database"): a binary rolled back onto a database with a
// breaking migration it does not know must report unhealthy here, and the
// deploy rolls back on what this says. Why it is unhealthy goes to the log,
// never into the answer, which anyone on the internet can read.
func Handler(log *slog.Logger, commit string, ready func(context.Context) error) http.HandlerFunc {
	ok := []byte("ok " + commit + "\n")
	unhealthy := []byte("unhealthy " + commit + "\n")

	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")

		if err := ready(ctx); err != nil {
			log.Warn("unhealthy", "err", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write(unhealthy)
			return
		}

		w.WriteHeader(http.StatusOK)
		w.Write(ok)
	}
}
