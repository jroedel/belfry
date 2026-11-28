// Package authapp is the sign-in pages: ask for a code, type it, sign out,
// and make the first owner (docs/03, "Signing in"). Adapted from drop-in
// forms' authapp.
//
// Every page that takes a write sits behind a per-address throttle as well as
// userbus's own limits: userbus counts codes and wrong guesses per person,
// and the throttle stops one source from asking about many addresses.
package authapp

import (
	"context"
	"embed"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/mail"
	"github.com/jroedel/belfry/foundation/oauth"
	"github.com/jroedel/belfry/foundation/web"
)

//go:embed templates
var templates embed.FS

// Config is what the sign-in pages need.
type Config struct {
	Log   *slog.Logger
	Users *userbus.Business
	Mail  mail.Sender
	Pages *page.Renderer

	// BootstrapSecret is [bootstrap] secret; empty turns the page off.
	BootstrapSecret string

	// BaseURL is belfry's public address, the OAuth issuer.
	BaseURL string

	// Fetcher fetches OAuth clients' metadata documents; its zero value
	// refuses any address that isn't public.
	Fetcher oauth.Fetcher

	// Now is the clock; time.Now outside tests.
	Now func() time.Time
}

// signInRate is how often one address may post to a sign-in page: five at
// once, then one every thirty seconds. From drop-in forms.
var signInRate = web.Rate{Burst: 5, Every: 30 * time.Second}

type app struct{ Config }

// Routes adds the sign-in pages to mux.
func Routes(mux *http.ServeMux, cfg Config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	for name, file := range map[string]string{
		"signin":    "templates/signin.html",
		"code":      "templates/code.html",
		"bootstrap": "templates/bootstrap.html",
		"authorize": "templates/authorize.html",
	} {
		if err := cfg.Pages.Add(name, templates, file); err != nil {
			return err
		}
	}

	a := app{cfg}

	throttle := web.Throttle(web.Throttling{
		Rate: signInRate,
		Key:  func(r *http.Request) string { return web.IPBucket(clientIP(r)) },
		Log:  cfg.Log,
	})

	mux.HandleFunc("GET /signin", a.signInForm)
	mux.Handle("POST /signin", throttle(http.HandlerFunc(a.requestCode)))
	mux.Handle("POST /signin/code", throttle(http.HandlerFunc(a.redeemCode)))
	mux.HandleFunc("POST /signout", a.signOut)
	mux.HandleFunc("GET "+PathAuthorize, a.authorizeForm)
	mux.HandleFunc("POST "+PathAuthorize, a.authorize)
	mux.HandleFunc("GET /bootstrap", a.bootstrapForm)
	mux.Handle("POST /bootstrap", throttle(http.HandlerFunc(a.bootstrap)))

	return nil
}

// clientIP is the visitor's address. belfry listens only on the loopback
// behind the host's Apache (cmd/belfry refuses any other address), whose
// proxy appends the address it was connected from to X-Forwarded-For;
// web.ClientIP reads that last entry and nothing the client wrote.
func clientIP(r *http.Request) string { return web.ClientIP(r, true) }

type signInView struct {
	Email, Next, Problem string
}

type codeView struct {
	Email, Next, Problem, Bootstrap string
}

type bootstrapView struct {
	Email, Name, Problem string
}

func (a app) signInForm(w http.ResponseWriter, r *http.Request) {
	next := mid.SafeNext(r.URL.Query().Get("next"))

	if _, ok := mid.PersonFrom(r.Context()); ok {
		http.Redirect(w, r, orHome(next), http.StatusSeeOther)
		return
	}

	a.Pages.Render(w, r, http.StatusOK, "signin", page.View{Title: "Sign in", Data: signInView{Next: next}})
}

func (a app) requestCode(w http.ResponseWriter, r *http.Request) {
	email, next := r.PostFormValue("email"), mid.SafeNext(r.PostFormValue("next"))

	req, err := a.Users.RequestSignIn(r.Context(), a.Now(), email, clientIP(r))
	switch {
	case errors.Is(err, userbus.ErrInvalidEmail):
		a.Pages.Render(w, r, http.StatusUnprocessableEntity, "signin", page.View{Title: "Sign in",
			Data: signInView{Email: email, Next: next, Problem: "That doesn't look like an email address."}})
		return
	case err != nil:
		a.fail(w, r, "requesting a sign-in code", err)
		return
	}

	if req.Sendable() {
		a.send(r, req)
	}

	a.Pages.Render(w, r, http.StatusOK, "code", page.View{Title: "Check your email",
		Data: codeView{Email: email, Next: next}})
}

func (a app) redeemCode(w http.ResponseWriter, r *http.Request) {
	email := r.PostFormValue("email")
	next := mid.SafeNext(r.PostFormValue("next"))
	bootstrap := r.PostFormValue("bootstrap")

	p, cred, expires, err := a.Users.SignInWithCode(r.Context(), a.Now(), email, r.PostFormValue("code"), clientIP(r))
	switch {
	case errors.Is(err, userbus.ErrDenied):
		a.Pages.Render(w, r, http.StatusUnprocessableEntity, "code", page.View{Title: "Check your email",
			Data: codeView{Email: email, Next: next, Bootstrap: bootstrap,
				Problem: "That code didn't work. Check it, or ask for a new one."}})
		return
	case err != nil:
		a.fail(w, r, "signing in", err)
		return
	}

	mid.SetSession(w, cred, expires)

	if bootstrap != "" {
		claimed, err := a.Users.ClaimBootstrap(r.Context(), a.Now(), a.BootstrapSecret, bootstrap, p)
		switch {
		case err == nil && claimed:
			a.Log.Info("the first owner is made", "person", p.ID.String())
		case err != nil && !errors.Is(err, userbus.ErrBootstrapClaimed):
			a.Log.Error("claiming the bootstrap", "id", web.RequestIDFrom(r.Context()), "err", err)
		}
	}

	http.Redirect(w, r, orHome(next), http.StatusSeeOther)
}

func (a app) signOut(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(mid.CookieName); err == nil {
		if err := a.Users.SignOut(r.Context(), c.Value, clientIP(r)); err != nil {
			a.Log.Error("signing out", "id", web.RequestIDFrom(r.Context()), "err", err)
		}
	}

	mid.ClearSession(w)
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

func (a app) bootstrapForm(w http.ResponseWriter, r *http.Request) {
	open, err := a.Users.BootstrapOpen(r.Context(), a.BootstrapSecret)
	switch {
	case err != nil:
		a.fail(w, r, "reading the bootstrap", err)
		return
	case !open:
		http.NotFound(w, r)
		return
	}

	a.Pages.Render(w, r, http.StatusOK, "bootstrap", page.View{Title: "Make the first owner", Data: bootstrapView{}})
}

func (a app) bootstrap(w http.ResponseWriter, r *http.Request) {
	secret, email, name := r.PostFormValue("secret"), r.PostFormValue("email"), r.PostFormValue("name")

	req, err := a.Users.BootstrapRequest(r.Context(), a.Now(), a.BootstrapSecret, secret, email, name, clientIP(r))
	switch {
	case errors.Is(err, userbus.ErrBootstrapClaimed):
		http.NotFound(w, r)
		return
	case errors.Is(err, userbus.ErrDenied):
		a.Log.Warn("a wrong bootstrap secret", "id", web.RequestIDFrom(r.Context()), "source", clientIP(r))
		a.Pages.Render(w, r, http.StatusUnprocessableEntity, "bootstrap", page.View{Title: "Make the first owner",
			Data: bootstrapView{Email: email, Name: name, Problem: "That is not the bootstrap secret."}})
		return
	case errors.Is(err, userbus.ErrInvalidEmail):
		a.Pages.Render(w, r, http.StatusUnprocessableEntity, "bootstrap", page.View{Title: "Make the first owner",
			Data: bootstrapView{Email: email, Name: name, Problem: "That doesn't look like an email address."}})
		return
	case err != nil:
		a.fail(w, r, "starting the bootstrap", err)
		return
	}

	if req.Sendable() {
		a.send(r, req)
	}

	a.Pages.Render(w, r, http.StatusOK, "code", page.View{Title: "Check your email",
		Data: codeView{Email: email, Bootstrap: secret}})
}

// send mails a sign-in code. The code comes first, alone on its line, under
// the words a verification mail uses: that is what mail clients recognise to
// offer "Copy code" (drop-in forms found the wording that works).
//
// It sends in the background and returns at once. Sending takes an SMTP
// conversation, and a page that waited for one only when the address had an
// account would tell anyone with a stopwatch who has one, which the page's
// words are careful not to (docs/03). The goroutine ends on its own: the
// send is bounded by mailTimeout, detached from the request so the request
// ending doesn't cancel it. A code in flight when belfry stops is lost, and
// the person asks for another.
func (a app) send(r *http.Request, req userbus.SignInRequest) {
	id := web.RequestIDFrom(r.Context())
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), mailTimeout)

	go func() {
		defer cancel()
		a.sendNow(ctx, id, req)
	}()
}

// mailTimeout bounds one sign-in mail's SMTP conversation.
const mailTimeout = 30 * time.Second

func (a app) sendNow(ctx context.Context, id string, req userbus.SignInRequest) {
	text := "Your verification code is:\r\n\r\n" +
		req.Code + "\r\n\r\n" +
		"This code will expire in 10 minutes. Type it on the page where you asked to sign in. " +
		"It works once.\r\n\r\n" +
		"Somebody asked to sign in to belfry as " + req.Person.Email + ". " +
		"If this was not you, nothing has happened and you can ignore this message.\r\n"

	err := a.Mail.Send(ctx, mail.Message{
		To:      req.Person.Email,
		Subject: "Your verification code for belfry",
		Text:    text,
	})
	if err != nil {
		// Loud: this is the failure that leaves someone waiting for a mail
		// that will never come, and the log is the only place to say so.
		a.Log.Error("a sign-in code could not be sent",
			"id", id, "person", req.Person.ID.String(), "err", err)
	}
}

func (a app) fail(w http.ResponseWriter, r *http.Request, doing string, err error) {
	a.Log.Error(doing, "id", web.RequestIDFrom(r.Context()), "err", err)
	http.Error(w, "Something went wrong on our end. Try again in a minute.", http.StatusInternalServerError)
}

func orHome(next string) string {
	if next == "" {
		return "/"
	}
	return next
}
