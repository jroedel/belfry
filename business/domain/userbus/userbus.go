// Package userbus is people, how they sign in, and their sessions (docs/03,
// "Signing in"). Ported from drop-in forms' userbus, which is the reference
// for signing in by emailed code across the sibling projects; belfry's own
// numbers come from docs/03.
//
// There are no passwords. A person types their address, belfry emails a
// six-digit code, and the code buys a session. The page reads the same
// whether or not the address belongs to anyone, so it can't be used to find
// out who has an account.
//
// The bus returns the code to send rather than sending it: mail is the app
// layer's, and the bus stays testable without a relay.
package userbus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/foundation/credential"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// docs/03's numbers, and drop-in forms' for what docs/03 leaves open.
const (
	// codeLife is how long a sign-in code works.
	codeLife = 10 * time.Minute

	// codeTries is how many attempts one code allows, right or wrong.
	codeTries = 5

	// codeBudget is how many wrong codes a person may type across all their
	// codes in CodeBudgetWindow before codes stop working for them.
	codeBudget = 10

	// codesPerWindow is how many codes one address may be sent in
	// CodeBudgetWindow. More requests are answered the same way, and send
	// nothing, so a stranger can't fill someone's inbox.
	codesPerWindow = 5

	// CodeBudgetWindow is how far back codes and wrong codes are counted.
	CodeBudgetWindow = time.Hour

	// sessionLife is how long a session lasts after it was last renewed.
	sessionLife = 30 * 24 * time.Hour

	// renewAfter is how stale a session's last renewal may be before a
	// request renews it. Renewing on every request would be a write per
	// page view for no gain.
	renewAfter = time.Hour
)

// Errors a caller can tell apart. Every refusal of a sign-in is ErrDenied,
// whatever the reason, because the reason tells a guesser which part was
// right.
var (
	ErrDenied           = errors.New("not signed in")
	ErrNotFound         = errors.New("not found")
	ErrInvalidEmail     = errors.New("that is not an email address")
	ErrBootstrapClaimed = errors.New("the first owner has already been made")

	// ErrInvalid is input a person can correct; the message after
	// "invalid: " says how.
	ErrInvalid = errors.New("invalid")
)

// Person is someone who can sign in.
type Person struct {
	ID        uuid.UUID
	Email     string
	Name      string
	Disabled  bool
	CreatedAt time.Time
}

// Label is how a person reads in the audit log and on pages.
func (p Person) Label() string {
	if p.Name != "" {
		return p.Name + " <" + p.Email + ">"
	}
	return p.Email
}

// SignInCode is a code's record. The code itself is not in it.
type SignInCode struct {
	ID        uuid.UUID
	PersonID  uuid.UUID
	Hash      []byte
	Tries     int
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    time.Time // zero until it is used
}

// Session is a signed-in browser.
type Session struct {
	ID         uuid.UUID
	PersonID   uuid.UUID
	Hash       []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
}

// SignInRequest is what RequestSignIn decided. Code is empty when nothing is
// to be sent; the page says the same either way.
type SignInRequest struct {
	Person Person
	Code   string
}

// Sendable reports whether there is a code to email.
func (r SignInRequest) Sendable() bool { return r.Code != "" }

// Storer is where people, codes and sessions are kept. userdb is the
// Postgres one.
type Storer interface {
	WithTx(tx pgdb.DB) Storer

	PersonByEmail(ctx context.Context, email string) (Person, error)
	PersonByID(ctx context.Context, id uuid.UUID) (Person, error)
	// LockPerson holds the person's row until the transaction ends, so
	// counts of their codes and wrong guesses are read one at a time.
	LockPerson(ctx context.Context, id uuid.UUID) error
	// EnsurePerson creates a person with this address, or returns the one
	// that has it.
	EnsurePerson(ctx context.Context, p Person) (Person, error)

	InsertSignInCode(ctx context.Context, c SignInCode) error
	LatestSignInCode(ctx context.Context, personID uuid.UUID) (SignInCode, error)
	SignInCodesSince(ctx context.Context, personID uuid.UUID, since time.Time) (int, error)
	SignInCodeFailures(ctx context.Context, personID uuid.UUID, since time.Time) (int, error)
	// TrySignInCode reserves one attempt, and reports false when none remain.
	TrySignInCode(ctx context.Context, id uuid.UUID, maxTries int) (bool, error)
	// UseSignInCode spends the code, and reports false when it was already
	// spent.
	UseSignInCode(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)

	InsertSession(ctx context.Context, s Session) error
	SessionByID(ctx context.Context, id uuid.UUID) (Session, error)
	RenewSession(ctx context.Context, id uuid.UUID, now, expires time.Time) error
	DeleteSession(ctx context.Context, id uuid.UUID) error

	InsertKey(ctx context.Context, k Key) error
	KeyByID(ctx context.Context, id uuid.UUID) (Key, error)
	// Keys lists a person's keys, newest first, revoked ones included.
	Keys(ctx context.Context, personID uuid.UUID) ([]Key, error)
	// RevokeKey reports false when the key was already revoked.
	RevokeKey(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	TouchKey(ctx context.Context, id uuid.UUID, now time.Time) error

	InsertAuthCode(ctx context.Context, c AuthCode) error
	// ClaimAuthCode spends an unused, unexpired code in one statement and
	// returns it; ErrNotFound when there is no such code to spend.
	ClaimAuthCode(ctx context.Context, id uuid.UUID, now time.Time) (AuthCode, error)

	// ClaimBootstrap records person as the bootstrap's claimant, and reports
	// false when it was already claimed.
	ClaimBootstrap(ctx context.Context, personID uuid.UUID, now time.Time) (bool, error)
	BootstrapClaimed(ctx context.Context) (bool, error)
}

// InTx runs fn inside one transaction. pgdb.Transactor makes one from a pool.
type InTx func(ctx context.Context, fn func(tx pgdb.DB) error) error

// Business signs people in.
type Business struct {
	log    *slog.Logger
	storer Storer
	audit  *auditbus.Business
	inTx   InTx

	// onClaim runs inside the bootstrap claim's transaction; see
	// OnBootstrapClaim.
	onClaim func(ctx context.Context, tx pgdb.DB, now time.Time, p Person) error
}

// New is a Business.
func New(log *slog.Logger, storer Storer, audit *auditbus.Business, inTx InTx) *Business {
	return &Business{log: log, storer: storer, audit: audit, inTx: inTx}
}

// NormaliseEmail is an address as it is stored and compared: trimmed, and
// refused unless it is one plain address.
func NormaliseEmail(raw string) (string, error) {
	raw = strings.TrimSpace(raw)

	addr, err := mail.ParseAddress(raw)
	if err != nil || addr.Name != "" || addr.Address != raw || !strings.Contains(raw, "@") {
		return "", ErrInvalidEmail
	}

	return raw, nil
}

// RequestSignIn decides whether to send a code to email, and makes one if so.
//
// Nothing is sent when the address belongs to nobody, to someone disabled, or
// to someone who has already been sent codesPerWindow codes this hour; the
// caller shows the same page in every case. source is the client's address,
// for the security log.
func (b *Business) RequestSignIn(ctx context.Context, now time.Time, email, source string) (SignInRequest, error) {
	email, err := NormaliseEmail(email)
	if err != nil {
		return SignInRequest{}, err
	}

	event := auditbus.SecurityEvent{Kind: auditbus.SignInRequested, Address: email, Source: source}

	p, err := b.storer.PersonByEmail(ctx, email)
	switch {
	case errors.Is(err, ErrNotFound):
		event.Detail = "no such person"
		return SignInRequest{}, b.audit.RecordSecurity(ctx, event)
	case err != nil:
		return SignInRequest{}, fmt.Errorf("reading people: %w", err)
	case p.Disabled:
		event.PersonID, event.Detail = p.ID.String(), "disabled"
		return SignInRequest{}, b.audit.RecordSecurity(ctx, event)
	}

	event.PersonID = p.ID.String()

	// Counting and inserting hold the person's row, so requests arriving
	// together are counted one after another: without it, parallel
	// requests all count four and all send.
	var code string
	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		if err := store.LockPerson(ctx, p.ID); err != nil {
			return err
		}

		sent, err := store.SignInCodesSince(ctx, p.ID, now.Add(-CodeBudgetWindow))
		switch {
		case err != nil:
			return fmt.Errorf("counting sign-in codes: %w", err)
		case sent >= codesPerWindow:
			event.Kind, event.Detail = auditbus.SignInThrottled, "too many codes this hour"
			return nil
		}

		code = mintCode()
		c := SignInCode{
			ID:        uuid.NewV7(),
			PersonID:  p.ID,
			CreatedAt: now,
			ExpiresAt: now.Add(codeLife),
		}
		c.Hash = credential.Hash(codeSecret(c.ID, code))

		if err := store.InsertSignInCode(ctx, c); err != nil {
			return fmt.Errorf("storing a sign-in code: %w", err)
		}
		return nil
	})
	if err != nil {
		return SignInRequest{}, err
	}

	if err := b.audit.RecordSecurity(ctx, event); err != nil {
		return SignInRequest{}, err
	}
	if code == "" {
		return SignInRequest{}, nil
	}

	return SignInRequest{Person: p, Code: code}, nil
}

// SignInWithCode redeems a code, and returns the person and a session
// credential to set as a cookie, valid until expires.
func (b *Business) SignInWithCode(ctx context.Context, now time.Time, email, typed, source string) (Person, string, time.Time, error) {
	email, err := NormaliseEmail(email)
	if err != nil {
		return Person{}, "", time.Time{}, ErrDenied
	}

	// The whole check runs holding the person's row (redeem locks it), so
	// the count of wrong codes this hour can't be read by many guesses at
	// once before any of them is recorded.
	var (
		p      Person
		detail string
	)
	err = b.inTx(ctx, func(tx pgdb.DB) error {
		var err error
		p, detail, err = b.redeem(ctx, b.storer.WithTx(tx), now, email, typed)
		return err
	})
	if err != nil {
		return Person{}, "", time.Time{}, err
	}

	event := auditbus.SecurityEvent{Address: email, Source: source, PersonID: idOrEmpty(p.ID)}
	if detail != "" {
		event.Kind, event.Detail = auditbus.SignInFailed, detail
		if err := b.audit.RecordSecurity(ctx, event); err != nil {
			return Person{}, "", time.Time{}, err
		}
		return Person{}, "", time.Time{}, ErrDenied
	}

	cred, expires, err := b.startSession(ctx, now, p.ID)
	if err != nil {
		return Person{}, "", time.Time{}, err
	}

	event.Kind = auditbus.SignInOK
	if err := b.audit.RecordSecurity(ctx, event); err != nil {
		return Person{}, "", time.Time{}, err
	}

	return p, cred, expires, nil
}

// redeem checks a code. A refusal comes back as a non-empty detail for the
// security log, not as an error; an error means the check itself failed.
func (b *Business) redeem(ctx context.Context, store Storer, now time.Time, email, typed string) (Person, string, error) {
	code := normaliseCode(typed)
	if code == "" {
		return Person{}, "not a code", nil
	}

	p, err := store.PersonByEmail(ctx, email)
	switch {
	case errors.Is(err, ErrNotFound):
		return Person{}, "no such person", nil
	case err != nil:
		return Person{}, "", fmt.Errorf("reading people: %w", err)
	case p.Disabled:
		return p, "disabled", nil
	}

	if err := store.LockPerson(ctx, p.ID); err != nil {
		return p, "", fmt.Errorf("locking the person: %w", err)
	}

	wrong, err := store.SignInCodeFailures(ctx, p.ID, now.Add(-CodeBudgetWindow))
	switch {
	case err != nil:
		return p, "", fmt.Errorf("counting wrong codes: %w", err)
	case wrong >= codeBudget:
		return p, "too many wrong codes this hour", nil
	}

	c, err := store.LatestSignInCode(ctx, p.ID)
	switch {
	case errors.Is(err, ErrNotFound):
		return p, "no code was sent", nil
	case err != nil:
		return p, "", fmt.Errorf("reading the sign-in code: %w", err)
	case !now.Before(c.ExpiresAt):
		return p, "code expired", nil
	case !c.UsedAt.IsZero():
		return p, "code already used", nil
	}

	// The attempt is reserved before the code is compared, so the limit
	// holds however many guesses arrive at once.
	reserved, err := store.TrySignInCode(ctx, c.ID, codeTries)
	switch {
	case err != nil:
		return p, "", fmt.Errorf("recording a sign-in attempt: %w", err)
	case !reserved:
		return p, "no tries left on this code", nil
	}

	if !credential.Verify(c.Hash, codeSecret(c.ID, code)) {
		return p, "wrong code", nil
	}

	// The claim is one statement: another request holding the same code may
	// have spent it since the read above.
	claimed, err := store.UseSignInCode(ctx, c.ID, now)
	switch {
	case err != nil:
		return p, "", fmt.Errorf("spending the sign-in code: %w", err)
	case !claimed:
		return p, "code already used", nil
	}

	return p, "", nil
}

func (b *Business) startSession(ctx context.Context, now time.Time, personID uuid.UUID) (string, time.Time, error) {
	cred := credential.Mint()
	expires := now.Add(sessionLife)

	err := b.storer.InsertSession(ctx, Session{
		ID:         cred.ID,
		PersonID:   personID,
		Hash:       cred.Hash,
		CreatedAt:  now,
		ExpiresAt:  expires,
		LastSeenAt: now,
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("starting a session: %w", err)
	}

	return cred.String(), expires, nil
}

// Authenticate returns the person a session credential belongs to. When the
// session has not been renewed for renewAfter, it is renewed for another
// sessionLife, and renewed reports true so the caller can refresh the
// cookie's expiry to match.
func (b *Business) Authenticate(ctx context.Context, now time.Time, presented string) (p Person, expires time.Time, renewed bool, err error) {
	id, secret, err := credential.Split(presented)
	if err != nil {
		return Person{}, time.Time{}, false, ErrDenied
	}

	s, err := b.storer.SessionByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return Person{}, time.Time{}, false, ErrDenied
	case err != nil:
		return Person{}, time.Time{}, false, fmt.Errorf("reading the session: %w", err)
	case !now.Before(s.ExpiresAt), !credential.Verify(s.Hash, secret):
		return Person{}, time.Time{}, false, ErrDenied
	}

	p, err = b.storer.PersonByID(ctx, s.PersonID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Person{}, time.Time{}, false, ErrDenied
	case err != nil:
		return Person{}, time.Time{}, false, fmt.Errorf("reading people: %w", err)
	case p.Disabled:
		return Person{}, time.Time{}, false, ErrDenied
	}

	expires = s.ExpiresAt
	if now.Sub(s.LastSeenAt) >= renewAfter {
		expires = now.Add(sessionLife)
		if err := b.storer.RenewSession(ctx, s.ID, now, expires); err != nil {
			return Person{}, time.Time{}, false, fmt.Errorf("renewing the session: %w", err)
		}
		renewed = true
	}

	return p, expires, renewed, nil
}

// SignOut ends the session a credential belongs to. A credential that names
// no session is already signed out.
func (b *Business) SignOut(ctx context.Context, presented, source string) error {
	id, secret, err := credential.Split(presented)
	if err != nil {
		return nil
	}

	// The secret is checked here too: an identifier alone authorises
	// nothing, not even ending someone else's session.
	s, err := b.storer.SessionByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("reading the session: %w", err)
	case !credential.Verify(s.Hash, secret):
		return nil
	}

	if err := b.storer.DeleteSession(ctx, id); err != nil {
		return fmt.Errorf("ending the session: %w", err)
	}

	return b.audit.RecordSecurity(ctx, auditbus.SecurityEvent{
		Kind: auditbus.SignOut, PersonID: s.PersonID.String(), Source: source,
	})
}

// PersonByID is one person.
func (b *Business) PersonByID(ctx context.Context, id uuid.UUID) (Person, error) {
	return b.storer.PersonByID(ctx, id)
}

// EnsurePerson returns the person with this address, creating them with name
// if there is none. Invitations use it (sitebus).
func (b *Business) EnsurePerson(ctx context.Context, now time.Time, email, name string) (Person, error) {
	email, err := NormaliseEmail(email)
	if err != nil {
		return Person{}, err
	}

	return b.storer.EnsurePerson(ctx, Person{
		ID: uuid.NewV7(), Email: email, Name: strings.TrimSpace(name), CreatedAt: now,
	})
}

func idOrEmpty(id uuid.UUID) string {
	if id == (uuid.UUID{}) {
		return ""
	}
	return id.String()
}
