// Package mid is the middleware that knows belfry's people: who is signed
// in, and who may see what. Adapted from drop-in forms' and stewards' mid.
package mid

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/web"
)

// CookieName is the session cookie. The __Host- prefix makes the browser
// refuse it unless it is Secure, has Path=/ and names no Domain, so no
// sibling subdomain can set or read it. Browsers treat localhost as secure,
// so it works on a developer's machine over plain http too.
const CookieName = "__Host-session"

type ctxKey int

const personKey ctxKey = 1

// PersonFrom is the signed-in person, if there is one.
func PersonFrom(ctx context.Context) (userbus.Person, bool) {
	p, ok := ctx.Value(personKey).(userbus.Person)
	return p, ok
}

// WithPerson is ctx carrying p, for tests of handlers behind Require.
func WithPerson(ctx context.Context, p userbus.Person) context.Context {
	return context.WithValue(ctx, personKey, p)
}

// Authenticate reads the session cookie and, when it is good, puts the person
// in the request's context. It refuses nobody: the sign-in pages sit behind it
// with everything else, and Require does the refusing.
//
// A session that was renewed has its cookie set again with the new expiry; a
// cookie that names no live session is cleared, so the browser stops sending
// it.
func Authenticate(log *slog.Logger, users *userbus.Business, now func() time.Time) web.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie(CookieName)
			if err != nil || c.Value == "" {
				next.ServeHTTP(w, r)
				return
			}

			p, expires, renewed, err := users.Authenticate(r.Context(), now(), c.Value)
			switch {
			case errors.Is(err, userbus.ErrDenied):
				ClearSession(w)
				next.ServeHTTP(w, r)
				return
			case err != nil:
				// The database is the trouble, not the visitor: answer as
				// signed out, and say so in the log.
				log.Error("authenticating", "id", web.RequestIDFrom(r.Context()), "err", err)
				next.ServeHTTP(w, r)
				return
			case renewed:
				SetSession(w, c.Value, expires)
			}

			next.ServeHTTP(w, r.WithContext(WithPerson(r.Context(), p)))
		})
	}
}

// Require refuses a request with no signed-in person. A page read is sent to
// the sign-in page, which brings the person back afterwards; anything else is
// a 403, because a write from a signed-out page has nothing to come back to.
func Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := PersonFrom(r.Context()); ok {
			next.ServeHTTP(w, r)
			return
		}

		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.Redirect(w, r, "/signin?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}

		http.Error(w, "Sign in first.", http.StatusForbidden)
	})
}

// SafeNext is raw when it is a path on this site, and empty otherwise, so a
// "next" parameter can't send someone elsewhere after signing in. (From
// drop-in forms.)
func SafeNext(raw string) string {
	switch {
	case raw == "", raw == "/":
		return ""
	case !strings.HasPrefix(raw, "/"), strings.HasPrefix(raw, "//"), strings.HasPrefix(raw, "/\\"):
		return ""
	case strings.ContainsAny(raw, "\r\n"):
		return ""
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return ""
	}

	return raw
}

// SetSession writes the session cookie.
//
// SameSite=Lax rather than Strict: Strict withholds the cookie on a
// cross-site top-level navigation, such as following a link to belfry from an
// alert email, which would arrive signed out. Cross-site writes are refused by
// web.SameOriginOnly instead.
func SetSession(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSession removes it. The other attributes must match the ones it was
// set with, or the browser treats it as a different cookie.
func ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
