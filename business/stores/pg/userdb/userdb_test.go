package userdb_test

import (
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/foundation/pgdb"
)

type fixture struct {
	users *userbus.Business
	audit *auditbus.Business
	now   time.Time
}

func setup(t *testing.T) fixture {
	t.Helper()

	pool := dbtest.Pool(t)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(slog.New(slog.DiscardHandler), userdb.New(pool), audit, pgdb.Transactor(pool))

	return fixture{users: users, audit: audit, now: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)}
}

func (f fixture) person(t *testing.T, email string) userbus.Person {
	t.Helper()

	p, err := f.users.EnsurePerson(t.Context(), f.now, email, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f fixture) code(t *testing.T, email string, at time.Time) string {
	t.Helper()

	req, err := f.users.RequestSignIn(t.Context(), at, email, "192.0.2.1")
	if err != nil || !req.Sendable() {
		t.Fatalf("RequestSignIn(%s) = %+v, %v; want a code", email, req, err)
	}
	return req.Code
}

func wrong(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

func TestSignInEndToEnd(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	p := f.person(t, "Admin.A@example.org")

	code := f.code(t, "admin.a@example.org", f.now)

	if _, _, _, err := f.users.SignInWithCode(ctx, f.now, "admin.a@example.org", wrong(code), "192.0.2.1"); !errors.Is(err, userbus.ErrDenied) {
		t.Fatalf("a wrong code: %v", err)
	}

	got, cred, expires, err := f.users.SignInWithCode(ctx, f.now.Add(time.Minute), "ADMIN.A@example.org", code[:3]+" "+code[3:], "192.0.2.1")
	if err != nil || got.ID != p.ID {
		t.Fatalf("the right code: %+v, %v", got, err)
	}
	if want := f.now.Add(time.Minute + 30*24*time.Hour); !expires.Equal(want) {
		t.Errorf("expires = %v, want %v", expires, want)
	}

	if _, _, _, err := f.users.SignInWithCode(ctx, f.now.Add(2*time.Minute), "admin.a@example.org", code, "192.0.2.1"); !errors.Is(err, userbus.ErrDenied) {
		t.Error("a code worked twice")
	}

	who, _, renewed, err := f.users.Authenticate(ctx, f.now.Add(10*time.Minute), cred)
	if err != nil || who.ID != p.ID || renewed {
		t.Fatalf("Authenticate = %+v, renewed %v, %v", who, renewed, err)
	}

	// Used after an hour, the session is renewed for another thirty days.
	later := f.now.Add(20 * 24 * time.Hour)
	_, exp, renewed, err := f.users.Authenticate(ctx, later, cred)
	if err != nil || !renewed || !exp.Equal(later.Add(30*24*time.Hour)) {
		t.Fatalf("after twenty days: expires %v, renewed %v, %v", exp, renewed, err)
	}

	if _, _, _, err := f.users.Authenticate(ctx, later, cred+"x"); !errors.Is(err, userbus.ErrDenied) {
		t.Error("a tampered credential was accepted")
	}

	if err := f.users.SignOut(ctx, cred, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.users.Authenticate(ctx, later, cred); !errors.Is(err, userbus.ErrDenied) {
		t.Error("a signed-out session still works")
	}

	events, err := f.audit.ListSecurity(ctx, auditbus.SecurityFilter{PersonID: p.ID.String()})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.Kind.String())
	}
	want := []string{"signout", "signin.failed", "signin.ok", "signin.failed", "signin.requested"}
	if len(kinds) != len(want) {
		t.Fatalf("security log = %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("security log = %v, want %v", kinds, want)
		}
	}
}

func TestSessionExpiresUnused(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")

	_, cred, _, err := f.users.SignInWithCode(t.Context(), f.now, "a@example.org", f.code(t, "a@example.org", f.now), "")
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := f.users.Authenticate(t.Context(), f.now.Add(31*24*time.Hour), cred); !errors.Is(err, userbus.ErrDenied) {
		t.Errorf("a session unused for 31 days = %v; want ErrDenied", err)
	}
}

func TestNoCodeForAStranger(t *testing.T) {
	f := setup(t)

	req, err := f.users.RequestSignIn(t.Context(), f.now, "nobody@example.org", "192.0.2.1")
	if err != nil || req.Sendable() {
		t.Fatalf("RequestSignIn for a stranger = %+v, %v; want nothing to send", req, err)
	}

	if _, err := f.users.RequestSignIn(t.Context(), f.now, "not an address", ""); !errors.Is(err, userbus.ErrInvalidEmail) {
		t.Errorf("a malformed address = %v", err)
	}
}

func TestACodeExpiresAfterTenMinutes(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")
	code := f.code(t, "a@example.org", f.now)

	if _, _, _, err := f.users.SignInWithCode(t.Context(), f.now.Add(10*time.Minute), "a@example.org", code, ""); !errors.Is(err, userbus.ErrDenied) {
		t.Errorf("a ten-minute-old code = %v; want ErrDenied", err)
	}
}

func TestOnlyTheNewestCodeWorks(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")
	first := f.code(t, "a@example.org", f.now)
	second := f.code(t, "a@example.org", f.now.Add(time.Second))

	if first != second {
		if _, _, _, err := f.users.SignInWithCode(t.Context(), f.now.Add(2*time.Second), "a@example.org", first, ""); !errors.Is(err, userbus.ErrDenied) {
			t.Error("an older code still works")
		}
	}
	if _, _, _, err := f.users.SignInWithCode(t.Context(), f.now.Add(2*time.Second), "a@example.org", second, ""); err != nil {
		t.Errorf("the newest code: %v", err)
	}
}

// docs/03: five wrong codes end that attempt, even if the sixth is right.
func TestFiveTriesPerCode(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")
	code := f.code(t, "a@example.org", f.now)

	for range 5 {
		f.users.SignInWithCode(t.Context(), f.now, "a@example.org", wrong(code), "")
	}

	if _, _, _, err := f.users.SignInWithCode(t.Context(), f.now, "a@example.org", code, ""); !errors.Is(err, userbus.ErrDenied) {
		t.Error("the right code worked after five wrong ones")
	}
}

// Asking for fresh codes doesn't buy fresh guesses: ten wrong codes an hour,
// across all of them.
func TestTenWrongCodesAnHourAcrossCodes(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")

	for i := range 2 {
		at := f.now.Add(time.Duration(i) * time.Minute)
		code := f.code(t, "a@example.org", at)
		for range 5 {
			f.users.SignInWithCode(t.Context(), at, "a@example.org", wrong(code), "")
		}
	}

	at := f.now.Add(3 * time.Minute)
	code := f.code(t, "a@example.org", at)
	if _, _, _, err := f.users.SignInWithCode(t.Context(), at, "a@example.org", code, ""); !errors.Is(err, userbus.ErrDenied) {
		t.Error("a right code worked after ten wrong ones this hour")
	}

	at = f.now.Add(2 * time.Hour)
	code = f.code(t, "a@example.org", at)
	if _, _, _, err := f.users.SignInWithCode(t.Context(), at, "a@example.org", code, ""); err != nil {
		t.Errorf("an hour later, the right code: %v", err)
	}
}

// A stranger can't fill someone's inbox: five codes an hour, then the page
// says the same and nothing is sent.
func TestFiveCodesAnHourPerAddress(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")

	for i := range 5 {
		f.code(t, "a@example.org", f.now.Add(time.Duration(i)*time.Second))
	}

	req, err := f.users.RequestSignIn(t.Context(), f.now.Add(time.Minute), "a@example.org", "192.0.2.9")
	if err != nil || req.Sendable() {
		t.Fatalf("a sixth code in an hour: %+v, %v; want nothing to send", req, err)
	}

	events, _ := f.audit.ListSecurity(t.Context(), auditbus.SecurityFilter{Address: "a@example.org", Limit: 1})
	if len(events) != 1 || events[0].Kind != auditbus.SignInThrottled {
		t.Errorf("the security log's newest event = %+v; want signin.throttled", events)
	}
}

func TestBootstrapIsClaimedOnce(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const secret = "the-bootstrap-secret"

	if open, err := f.users.BootstrapOpen(ctx, ""); err != nil || open {
		t.Errorf("with no secret configured, open = %v, %v", open, err)
	}

	if _, err := f.users.BootstrapRequest(ctx, f.now, secret, "wrong", "owner@example.org", "Owner", ""); !errors.Is(err, userbus.ErrDenied) {
		t.Errorf("a wrong secret = %v", err)
	}

	req, err := f.users.BootstrapRequest(ctx, f.now, secret, secret, "owner@example.org", "Owner", "192.0.2.1")
	if err != nil || !req.Sendable() {
		t.Fatalf("BootstrapRequest = %+v, %v", req, err)
	}

	p, _, _, err := f.users.SignInWithCode(ctx, f.now, "owner@example.org", req.Code, "")
	if err != nil {
		t.Fatal(err)
	}

	claimed, err := f.users.ClaimBootstrap(ctx, f.now, secret, secret, p)
	if err != nil || !claimed {
		t.Fatalf("ClaimBootstrap = %v, %v", claimed, err)
	}

	other := f.person(t, "other@example.org")
	if _, err := f.users.ClaimBootstrap(ctx, f.now, secret, secret, other); !errors.Is(err, userbus.ErrBootstrapClaimed) {
		t.Errorf("a second claim = %v; want ErrBootstrapClaimed", err)
	}
	if open, _ := f.users.BootstrapOpen(ctx, secret); open {
		t.Error("the bootstrap is still open after its claim")
	}

	entries, err := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.OwnerBootstrap})
	if err != nil || len(entries) != 1 || entries[0].Actor.ID != p.ID.String() {
		t.Errorf("audit = %+v, %v; want one owner.bootstrap by the claimant", entries, err)
	}
}

func TestEnsurePersonIsOnePerAddress(t *testing.T) {
	f := setup(t)

	a := f.person(t, "A@example.org")
	b := f.person(t, "a@EXAMPLE.org")
	if a.ID != b.ID {
		t.Errorf("two people for one address: %v and %v", a.ID, b.ID)
	}
}

// A session's identifier alone ends nothing: signing out checks the secret
// as signing in does.
func TestSignOutNeedsTheWholeCredential(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")

	_, cred, _, err := f.users.SignInWithCode(t.Context(), f.now, "a@example.org", f.code(t, "a@example.org", f.now), "")
	if err != nil {
		t.Fatal(err)
	}

	id, _, _ := strings.Cut(cred, ".")
	if err := f.users.SignOut(t.Context(), id+".AAAAAAAAAAAAAAAAAAAAAAAAAA", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.users.Authenticate(t.Context(), f.now, cred); err != nil {
		t.Errorf("a forged sign-out ended the session: %v", err)
	}
}

// Requests arriving together are counted one after another: an hour's five
// codes stay five however many ask at once.
func TestFiveCodesAnHourHoldsInParallel(t *testing.T) {
	f := setup(t)
	f.person(t, "a@example.org")

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		sent int
	)
	for i := range 12 {
		wg.Go(func() {
			req, err := f.users.RequestSignIn(t.Context(), f.now.Add(time.Duration(i)*time.Millisecond), "a@example.org", "")
			if err != nil {
				t.Error(err)
				return
			}
			if req.Sendable() {
				mu.Lock()
				sent++
				mu.Unlock()
			}
		})
	}
	wg.Wait()

	if sent != 5 {
		t.Errorf("%d codes sent to twelve parallel requests; want 5", sent)
	}
}
