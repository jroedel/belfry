// Package userdb keeps userbus's people, codes and sessions in Postgres
// (migration 0003_people).
package userdb

import (
	"context"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Store is userbus.Storer on Postgres.
type Store struct {
	db pgdb.DB
}

// New is a Store on db, a pool or a transaction.
func New(db pgdb.DB) *Store { return &Store{db: db} }

// WithTx is this Store writing inside tx.
func (s *Store) WithTx(tx pgdb.DB) userbus.Storer { return &Store{db: tx} }

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return userbus.ErrNotFound
	}
	return err
}

const personColumns = "id, email, name, disabled, created_at"

func scanPerson(row pgx.Row) (userbus.Person, error) {
	var p userbus.Person
	err := row.Scan(&p.ID, &p.Email, &p.Name, &p.Disabled, &p.CreatedAt)
	p.CreatedAt = p.CreatedAt.UTC()
	return p, notFound(err)
}

func (s *Store) PersonByEmail(ctx context.Context, email string) (userbus.Person, error) {
	return scanPerson(s.db.QueryRow(ctx,
		"SELECT "+personColumns+" FROM person WHERE lower(email) = lower($1)", email))
}

func (s *Store) PersonByID(ctx context.Context, id uuid.UUID) (userbus.Person, error) {
	return scanPerson(s.db.QueryRow(ctx,
		"SELECT "+personColumns+" FROM person WHERE id = $1", id))
}

func (s *Store) LockPerson(ctx context.Context, id uuid.UUID) error {
	_, err := s.db.Exec(ctx, "SELECT 1 FROM person WHERE id = $1 FOR UPDATE", id)
	return err
}

// EnsurePerson inserts p, or returns the person who already has its address.
// One statement for the insert, so two invitations to one address can't
// make two people.
func (s *Store) EnsurePerson(ctx context.Context, p userbus.Person) (userbus.Person, error) {
	_, err := s.db.Exec(ctx, `
		INSERT INTO person (id, email, name, created_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT ((lower(email))) DO NOTHING`,
		p.ID, p.Email, p.Name, p.CreatedAt)
	if err != nil {
		return userbus.Person{}, err
	}

	return s.PersonByEmail(ctx, p.Email)
}

func (s *Store) InsertSignInCode(ctx context.Context, c userbus.SignInCode) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO signin_code (id, person_id, hash, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5)`,
		c.ID, c.PersonID, c.Hash, c.CreatedAt, c.ExpiresAt)
	return err
}

// LatestSignInCode is the newest code; only it works.
func (s *Store) LatestSignInCode(ctx context.Context, personID uuid.UUID) (userbus.SignInCode, error) {
	var (
		c    userbus.SignInCode
		used *time.Time
	)
	err := s.db.QueryRow(ctx, `
		SELECT id, person_id, hash, tries, created_at, expires_at, used_at
		FROM signin_code WHERE person_id = $1
		ORDER BY created_at DESC, id DESC LIMIT 1`, personID).
		Scan(&c.ID, &c.PersonID, &c.Hash, &c.Tries, &c.CreatedAt, &c.ExpiresAt, &used)
	if used != nil {
		c.UsedAt = *used
	}
	return c, notFound(err)
}

func (s *Store) SignInCodesSince(ctx context.Context, personID uuid.UUID, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx,
		"SELECT count(*) FROM signin_code WHERE person_id = $1 AND created_at > $2",
		personID, since).Scan(&n)
	return n, err
}

// SignInCodeFailures counts wrong attempts: every attempt on a code that was
// not used is wrong, and on a used code all but the last.
func (s *Store) SignInCodeFailures(ctx context.Context, personID uuid.UUID, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `
		SELECT coalesce(sum(CASE WHEN used_at IS NULL THEN tries ELSE greatest(tries - 1, 0) END), 0)
		FROM signin_code WHERE person_id = $1 AND created_at > $2`,
		personID, since).Scan(&n)
	return n, err
}

func (s *Store) TrySignInCode(ctx context.Context, id uuid.UUID, maxTries int) (bool, error) {
	tag, err := s.db.Exec(ctx,
		"UPDATE signin_code SET tries = tries + 1 WHERE id = $1 AND tries < $2 AND used_at IS NULL",
		id, maxTries)
	return tag.RowsAffected() == 1, err
}

func (s *Store) UseSignInCode(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx,
		"UPDATE signin_code SET used_at = $2 WHERE id = $1 AND used_at IS NULL", id, now)
	return tag.RowsAffected() == 1, err
}

func (s *Store) InsertSession(ctx context.Context, ses userbus.Session) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO session (id, person_id, hash, created_at, expires_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		ses.ID, ses.PersonID, ses.Hash, ses.CreatedAt, ses.ExpiresAt, ses.LastSeenAt)
	return err
}

func (s *Store) SessionByID(ctx context.Context, id uuid.UUID) (userbus.Session, error) {
	var ses userbus.Session
	err := s.db.QueryRow(ctx, `
		SELECT id, person_id, hash, created_at, expires_at, last_seen_at
		FROM session WHERE id = $1`, id).
		Scan(&ses.ID, &ses.PersonID, &ses.Hash, &ses.CreatedAt, &ses.ExpiresAt, &ses.LastSeenAt)
	return ses, notFound(err)
}

func (s *Store) RenewSession(ctx context.Context, id uuid.UUID, now, expires time.Time) error {
	_, err := s.db.Exec(ctx,
		"UPDATE session SET last_seen_at = $2, expires_at = $3 WHERE id = $1", id, now, expires)
	return err
}

func (s *Store) DeleteSession(ctx context.Context, id uuid.UUID) error {
	_, err := s.db.Exec(ctx, "DELETE FROM session WHERE id = $1", id)
	return err
}

func (s *Store) ClaimBootstrap(ctx context.Context, personID uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx,
		"INSERT INTO bootstrap (id, person_id, claimed_at) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
		personID, now)
	return tag.RowsAffected() == 1, err
}

func (s *Store) BootstrapClaimed(ctx context.Context) (bool, error) {
	var claimed bool
	err := s.db.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM bootstrap)").Scan(&claimed)
	return claimed, err
}
