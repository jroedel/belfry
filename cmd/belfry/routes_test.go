package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg/alertdb"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/declareddb"
	"github.com/jroedel/belfry/business/stores/pg/proposaldb"
	"github.com/jroedel/belfry/business/stores/pg/sentineldb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/foundation/mail"
	"github.com/jroedel/belfry/foundation/oauth"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/seal"
)

const (
	testBase      = "https://belfry.example.org"
	testBootstrap = "test-bootstrap-secret"
)

// server is the whole app, middleware included, on a fresh database, with a
// mail recorder in place of the relay.
type server struct {
	t         *testing.T
	srv       *httptest.Server
	mail      *mail.Recorder
	users     *userbus.Business
	audit     *auditbus.Business
	alerts    *alertbus.Business
	declared  *declaredbus.Business
	sites     *sitebus.Business
	sentinels *sentinelbus.Business
	proposals *proposalbus.Business

	// stopping is closed by a test to tell belfry it is being stopped.
	stopping chan struct{}
}

func newServer(t *testing.T, ready func(context.Context) error) server {
	t.Helper()
	return newServerWith(t, ready, oauth.Fetcher{})
}

// newServerWith is newServer whose OAuth fetcher is f, for a test that
// serves a client's document itself.
func newServerWith(t *testing.T, ready func(context.Context) error, f oauth.Fetcher) server {
	t.Helper()

	pool := dbtest.Pool(t)
	log := slog.New(slog.DiscardHandler)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), "https://belfry.example.org")
	wifiKey, err := seal.NewKeyring("k1", bytes.Repeat([]byte{7}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	sites.UseWiFiKey(wifiKey)
	sentinels := sentinelbus.New(log, sentineldb.New(pool), audit, pgdb.Transactor(pool), sites.SiteProbes)
	rec := &mail.Recorder{}
	alerts := alertbus.New(log, alertdb.New(pool), audit, pgdb.Transactor(pool), rec, testBase)
	declared := declaredbus.New(log, declareddb.New(pool), audit, pgdb.Transactor(pool))
	connect(log, sites, sentinels, alerts, declared)
	proposals := proposalbus.New(log, proposaldb.New(pool), audit, pgdb.Transactor(pool), sentinels, sites, declared, alerts)
	proposals.UseMail(rec, testBase, sites.Access)
	if err := sentinels.KeepPartitions(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}

	if ready == nil {
		ready = func(context.Context) error { return nil }
	}

	stopping := make(chan struct{})
	h, err := routes(deps{log: log, ready: ready, users: users, sites: sites, sentinels: sentinels, alerts: alerts, declared: declared, proposals: proposals, audit: audit, mail: rec, baseURL: testBase, bootstrap: testBootstrap, stopping: stopping, fetcher: f})
	if err != nil {
		t.Fatal(err)
	}

	return server{t: t, srv: httptest.NewTestServer(t, h), mail: rec, users: users, audit: audit, alerts: alerts, declared: declared,
		sites: sites, sentinels: sentinels, proposals: proposals, stopping: stopping}
}

// do sends one request as a page of this site would, with the session
// cookie when there is one, and follows no redirect.
func (s server) do(method, path string, form url.Values, cookie string) (*http.Response, string) {
	s.t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequest(method, "http://belfry.test"+path, body)
	if err != nil {
		s.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: mid.CookieName, Value: cookie})
	}

	// A copy, so that changing how it follows redirects doesn't touch a
	// request another goroutine is making with the server's own client.
	client := *s.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}

	return resp, string(b)
}

// awaitMail waits for the message after the first before ones: sign-in codes
// are sent in the background.
func (s server) awaitMail(before int) (mail.Message, bool) {
	s.t.Helper()

	ctx, cancel := context.WithTimeout(s.t.Context(), 5*time.Second)
	defer cancel()
	return s.mail.Await(ctx, before+1)
}

func sessionFrom(resp *http.Response) string {
	for _, c := range resp.Cookies() {
		if c.Name == mid.CookieName && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

var sixDigits = regexp.MustCompile(`\b\d{6}\b`)

// signIn goes through the sign-in pages as a person would, and returns the
// session cookie.
func (s server) signIn(email string) string {
	s.t.Helper()

	before := s.mail.Len()
	resp, _ := s.do("POST", "/signin", url.Values{"email": {email}}, "")
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("POST /signin = %d", resp.StatusCode)
	}

	m, ok := s.awaitMail(before)
	if !ok || m.To != email {
		s.t.Fatalf("no code was mailed to %s", email)
	}

	resp, _ = s.do("POST", "/signin/code", url.Values{"email": {email}, "code": {sixDigits.FindString(m.Text)}}, "")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		s.t.Fatalf("POST /signin/code = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	cookie := sessionFrom(resp)
	if cookie == "" {
		s.t.Fatal("no session cookie")
	}
	return cookie
}

func TestHealthz(t *testing.T) {
	s := newServer(t, nil)
	resp, body := s.do("GET", "/healthz", nil, "")

	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, "ok ") {
		t.Fatalf("status %d, body %q; want 200 and ok <commit>", resp.StatusCode, body)
	}
}

// /healthz answers 503 when the schema check fails, and says why only in the
// log: the answer is public.
func TestHealthzUnhealthy(t *testing.T) {
	s := newServer(t, func(context.Context) error { return errors.New("secret detail") })
	resp, body := s.do("GET", "/healthz", nil, "")

	if resp.StatusCode != http.StatusServiceUnavailable || !strings.HasPrefix(body, "unhealthy ") || strings.Contains(body, "secret") {
		t.Fatalf("status %d, body %q; want 503 and unhealthy <commit> with no detail", resp.StatusCode, body)
	}
}

// / is answered by belfry, with its headers, even when it only says where to
// sign in: the deploy's public check looks for the Content-Security-Policy.
func TestFrontPageSendsAStrangerToSignIn(t *testing.T) {
	s := newServer(t, nil)
	resp, _ := s.do("GET", "/", nil, "")

	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/signin") {
		t.Fatalf("GET / = %d to %q; want 303 to /signin", resp.StatusCode, resp.Header.Get("Location"))
	}

	if csp := resp.Header.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "default-src 'none'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestSignInAndOut(t *testing.T) {
	s := newServer(t, nil)
	if _, err := s.users.EnsurePerson(t.Context(), timeNow(), "admin.a@example.org", "Admin A"); err != nil {
		t.Fatal(err)
	}

	cookie := s.signIn("admin.a@example.org")

	resp, body := s.do("GET", "/", nil, cookie)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Admin A &lt;admin.a@example.org&gt;") {
		t.Fatalf("GET / signed in = %d:\n%s", resp.StatusCode, body)
	}

	resp, _ = s.do("POST", "/signout", url.Values{}, cookie)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /signout = %d", resp.StatusCode)
	}

	if resp, _ := s.do("GET", "/", nil, cookie); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("after signing out, GET / = %d; want the sign-in redirect", resp.StatusCode)
	}
}

// The page reads the same whether or not the address has an account, and
// nothing is mailed to a stranger.
func TestSignInSaysNothingAboutWhoHasAnAccount(t *testing.T) {
	s := newServer(t, nil)
	if _, err := s.users.EnsurePerson(t.Context(), timeNow(), "known@example.org", ""); err != nil {
		t.Fatal(err)
	}

	_, known := s.do("POST", "/signin", url.Values{"email": {"known@example.org"}}, "")
	sent := s.mail.Len()
	_, stranger := s.do("POST", "/signin", url.Values{"email": {"stranger@example.org"}}, "")

	if s.mail.Len() != sent {
		t.Error("a code was mailed to a stranger")
	}
	if strings.ReplaceAll(known, "known@", "X@") != strings.ReplaceAll(stranger, "stranger@", "X@") {
		t.Error("the page differs for an address with an account")
	}
}

func TestAWrongCodeIsRefused(t *testing.T) {
	s := newServer(t, nil)
	s.users.EnsurePerson(t.Context(), timeNow(), "a@example.org", "")
	s.do("POST", "/signin", url.Values{"email": {"a@example.org"}}, "")

	resp, body := s.do("POST", "/signin/code", url.Values{"email": {"a@example.org"}, "code": {"12345x"}}, "")
	if resp.StatusCode != http.StatusUnprocessableEntity || sessionFrom(resp) != "" || !strings.Contains(body, "didn&#39;t work") {
		t.Fatalf("a wrong code = %d, cookie %q", resp.StatusCode, sessionFrom(resp))
	}
}

// A write from another site is refused before anything acts on it.
func TestCrossSiteWritesAreRefused(t *testing.T) {
	s := newServer(t, nil)

	req, _ := http.NewRequest("POST", "http://belfry.test"+"/signin", strings.NewReader("email=a%40example.org"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")

	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-site POST /signin = %d; want 403", resp.StatusCode)
	}
}

func TestBootstrapMakesTheFirstOwnerOnce(t *testing.T) {
	s := newServer(t, nil)

	if resp, _ := s.do("GET", "/bootstrap", nil, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /bootstrap before any owner = %d", resp.StatusCode)
	}

	resp, _ := s.do("POST", "/bootstrap", url.Values{"secret": {"wrong"}, "email": {"owner@example.org"}}, "")
	if resp.StatusCode != http.StatusUnprocessableEntity || s.mail.Len() != 0 {
		t.Fatalf("a wrong secret = %d, %d mails", resp.StatusCode, s.mail.Len())
	}

	resp, body := s.do("POST", "/bootstrap", url.Values{"secret": {testBootstrap}, "email": {"owner@example.org"}, "name": {"Owner"}}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `name="bootstrap"`) {
		t.Fatalf("POST /bootstrap = %d", resp.StatusCode)
	}

	m, _ := s.awaitMail(0)
	resp, _ = s.do("POST", "/signin/code", url.Values{
		"email": {"owner@example.org"}, "code": {sixDigits.FindString(m.Text)}, "bootstrap": {testBootstrap},
	}, "")
	if resp.StatusCode != http.StatusSeeOther || sessionFrom(resp) == "" {
		t.Fatalf("redeeming the bootstrap code = %d", resp.StatusCode)
	}

	if resp, _ := s.do("GET", "/bootstrap", nil, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /bootstrap after the first owner = %d; want 404", resp.StatusCode)
	}

	entries, _ := s.audit.List(t.Context(), auditbus.Filter{Verb: auditbus.OwnerBootstrap})
	if len(entries) != 1 {
		t.Errorf("%d owner.bootstrap entries; want 1", len(entries))
	}
}

func TestSignInBringsYouBack(t *testing.T) {
	s := newServer(t, nil)
	s.users.EnsurePerson(t.Context(), timeNow(), "a@example.org", "")

	_, body := s.do("GET", "/signin?next=%2Fsites", nil, "")
	if !strings.Contains(body, `name="next" value="/sites"`) {
		t.Errorf("the sign-in page lost next=/sites")
	}

	_, body = s.do("GET", "/signin?next=https%3A%2F%2Fevil.example", nil, "")
	if strings.Contains(body, "evil.example") {
		t.Errorf("the sign-in page kept a next that leaves the site")
	}
}

func TestUnknownPathIsTheAppsNotFound(t *testing.T) {
	s := newServer(t, nil)
	resp, _ := s.do("GET", "/index.html.bak", nil, "")

	if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("status %d, CSP %q; want the app's own 404", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}
}

func timeNow() time.Time { return time.Now() }
