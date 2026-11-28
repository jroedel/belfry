package mid

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/web"
)

const keyKey ctxKey = 2

// KeyFrom is the MCP key a request was authenticated with, if it was.
func KeyFrom(ctx context.Context) (userbus.Key, bool) {
	k, ok := ctx.Value(keyKey).(userbus.Key)
	return k, ok
}

// Bearer authenticates a request by the MCP key in its Authorization
// header, and refuses one without a good key with 401. challenge is the
// WWW-Authenticate header's value, which tells an MCP client where to
// start OAuth (docs/03, "MCP authorization").
//
// A request through a key carries both the person and the key, so whatever
// it does is recorded as Claude acting on the person's behalf.
func Bearer(log *slog.Logger, users *userbus.Business, now func() time.Time, challenge string) web.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			refuse := func(msg string) {
				w.Header().Set("WWW-Authenticate", challenge)
				http.Error(w, msg, http.StatusUnauthorized)
			}

			scheme, presented, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			if !strings.EqualFold(scheme, "Bearer") || presented == "" {
				refuse("This needs a belfry key: connect through OAuth, or make one on your page in belfry.")
				return
			}

			p, k, err := users.AuthenticateKey(r.Context(), now(), strings.TrimSpace(presented))
			switch {
			case errors.Is(err, userbus.ErrDenied):
				refuse("That key doesn't work: it was revoked, or it is not a belfry key.")
				return
			case err != nil:
				log.Error("authenticating a key", "id", web.RequestIDFrom(r.Context()), "err", err)
				http.Error(w, "belfry could not check the key. Try again in a minute.", http.StatusInternalServerError)
				return
			}

			ctx := context.WithValue(WithPerson(r.Context(), p), keyKey, k)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
