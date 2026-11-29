package userbus

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/foundation/credential"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// KeyPrefix starts every MCP key, so a key pasted somewhere it shouldn't be
// is recognisable as belfry's, by a person or a secret scanner.
const KeyPrefix = "belfry_"

// touchEvery is how stale a key's last use may be before it is written
// again: often enough for the person's page to say when a key was last
// used, rarely enough that every MCP call isn't a write.
const touchEvery = time.Minute

// maxKeyName caps a key's name.
const maxKeyName = 80

// Key is an MCP key (docs/03, "MCP authorization"): what a client presents
// at /mcp to act for one person.
type Key struct {
	ID       uuid.UUID
	PersonID uuid.UUID

	// Name is how the key is listed, after its client: "Claude, for
	// admin A".
	Name string

	// ClientID is the OAuth client the key was issued to, a Client ID
	// Metadata Document's URL; empty for a key the person made by hand.
	ClientID string

	Hash       []byte
	CreatedAt  time.Time
	LastUsedAt time.Time // zero until first used
	RevokedAt  time.Time // zero while it works
}

// Actor is p as the audit log names a person acting for themselves, for a
// bus that takes an actor because Claude may act too.
func (p Person) Actor() auditbus.Actor { return personActor(p) }

func personActor(p Person) auditbus.Actor {
	return auditbus.Actor{Kind: auditbus.ActorPerson, ID: p.ID.String(), Label: p.Label()}
}

// Live reports whether the key still works.
func (k Key) Live() bool { return k.RevokedAt.IsZero() }

// CreateKey makes a key for p and returns it with the credential to
// present, which is shown once and kept nowhere. clientID is empty for a
// key made by hand on the person's page.
func (b *Business) CreateKey(ctx context.Context, now time.Time, p Person, name, clientID string) (Key, string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return Key{}, "", fmt.Errorf("%w: give the key a name, such as the computer or the client it is for", ErrInvalid)
	case len([]rune(name)) > maxKeyName:
		return Key{}, "", fmt.Errorf("%w: a key's name is at most %d characters", ErrInvalid, maxKeyName)
	case strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return Key{}, "", fmt.Errorf("%w: a key's name can't hold control characters", ErrInvalid)
	}

	var (
		k      Key
		secret string
	)
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		var err error
		k, secret, err = b.createKey(ctx, tx, now, p, name, clientID, "")
		return err
	})
	if err != nil {
		return Key{}, "", fmt.Errorf("making a key: %w", err)
	}
	return k, secret, nil
}

// createKey makes a key inside tx, with its audit entry. reason says how it
// came to be, for one issued through OAuth.
func (b *Business) createKey(ctx context.Context, tx pgdb.DB, now time.Time, p Person, name, clientID, reason string) (Key, string, error) {
	cred := credential.Mint()
	k := Key{ID: cred.ID, PersonID: p.ID, Name: name, ClientID: clientID, Hash: cred.Hash, CreatedAt: now}

	if err := b.storer.WithTx(tx).InsertKey(ctx, k); err != nil {
		return Key{}, "", err
	}
	err := b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
		Actor:      personActor(p),
		Verb:       auditbus.KeyCreate,
		ObjectType: "mcp_key",
		ObjectID:   k.ID.String(),
		After:      auditbus.JSON(map[string]string{"name": k.Name, "client_id": k.ClientID}),
		Reason:     reason,
	})
	if err != nil {
		return Key{}, "", err
	}
	return k, KeyPrefix + cred.String(), nil
}

// Keys lists p's keys, newest first.
func (b *Business) Keys(ctx context.Context, p Person) ([]Key, error) {
	keys, err := b.storer.Keys(ctx, p.ID)
	if err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	return keys, nil
}

// RevokeKey stops one of p's keys working. Another person's key is
// ErrNotFound: nobody revokes a key that isn't theirs from their own page.
func (b *Business) RevokeKey(ctx context.Context, now time.Time, p Person, keyID uuid.UUID) error {
	err := b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)

		k, err := store.KeyByID(ctx, keyID)
		switch {
		case err != nil:
			return err
		case k.PersonID != p.ID:
			return ErrNotFound
		}

		revoked, err := store.RevokeKey(ctx, keyID, now)
		if err != nil || !revoked {
			return err
		}

		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor:      personActor(p),
			Verb:       auditbus.KeyRevoke,
			ObjectType: "mcp_key",
			ObjectID:   k.ID.String(),
			Before:     auditbus.JSON(map[string]string{"name": k.Name, "client_id": k.ClientID}),
		})
	})
	if err != nil {
		return fmt.Errorf("revoking a key: %w", err)
	}
	return nil
}

// AuthenticateKey returns the person and key a presented MCP key belongs
// to. Anything that isn't a live key of an enabled person is ErrDenied,
// with no word of which part was wrong.
func (b *Business) AuthenticateKey(ctx context.Context, now time.Time, presented string) (Person, Key, error) {
	raw, ok := strings.CutPrefix(presented, KeyPrefix)
	if !ok {
		return Person{}, Key{}, ErrDenied
	}
	id, secret, err := credential.Split(raw)
	if err != nil {
		return Person{}, Key{}, ErrDenied
	}

	k, err := b.storer.KeyByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return Person{}, Key{}, ErrDenied
	case err != nil:
		return Person{}, Key{}, fmt.Errorf("reading the key: %w", err)
	case !k.Live(), !credential.Verify(k.Hash, secret):
		return Person{}, Key{}, ErrDenied
	}

	p, err := b.storer.PersonByID(ctx, k.PersonID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Person{}, Key{}, ErrDenied
	case err != nil:
		return Person{}, Key{}, fmt.Errorf("reading people: %w", err)
	case p.Disabled:
		return Person{}, Key{}, ErrDenied
	}

	if now.Sub(k.LastUsedAt) >= touchEvery {
		if err := b.storer.TouchKey(ctx, k.ID, now); err != nil {
			b.log.Warn("a key's last use could not be recorded", "key", k.ID.String(), "err", err)
		}
		k.LastUsedAt = now
	}

	return p, k, nil
}
