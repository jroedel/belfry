package userbus

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jroedel/belfry/foundation/credential"
	"github.com/jroedel/belfry/foundation/oauth"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// authCodeLife is how long an authorization code works: long enough to
// travel from the browser to the client and back, as RFC 6749 asks, no
// longer than ten minutes.
const authCodeLife = 5 * time.Minute

// ErrGrant is an authorization code that can't be redeemed: wrong,
// already used, expired, or presented with the wrong client, redirect URI
// or verifier. One error for all of them (RFC 6749's invalid_grant).
var ErrGrant = errors.New("the authorization code is not valid")

// AuthCode is an OAuth authorization code: a person's approval of one
// client, waiting to be exchanged for an MCP key.
type AuthCode struct {
	ID          uuid.UUID
	PersonID    uuid.UUID
	Hash        []byte
	ClientID    string
	ClientName  string
	RedirectURI string
	Challenge   string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	UsedAt      time.Time
}

// IssueCode records that p approved client to read belfry as them, and
// returns the code to send to redirectURI. The caller has checked the
// client's document and that redirectURI is one of its own.
func (b *Business) IssueCode(ctx context.Context, now time.Time, p Person, client oauth.Client, redirectURI, challenge string) (string, error) {
	if !oauth.ValidChallenge(challenge) {
		return "", fmt.Errorf("%w: the code challenge is not an S256 challenge", ErrInvalid)
	}

	cred := credential.Mint()
	err := b.storer.InsertAuthCode(ctx, AuthCode{
		ID: cred.ID, PersonID: p.ID, Hash: cred.Hash,
		ClientID: client.ClientID, ClientName: client.ClientName, RedirectURI: redirectURI, Challenge: challenge,
		CreatedAt: now, ExpiresAt: now.Add(authCodeLife),
	})
	if err != nil {
		return "", fmt.Errorf("issuing a code: %w", err)
	}
	return cred.String(), nil
}

// RedeemCode exchanges a code for an MCP key named after the client and
// the person ("Claude, for admin A"), checking that it is presented by the
// client it was issued to, for the same redirect URI, with the verifier
// its challenge was made from.
//
// The code is spent before anything else is checked, in a statement of
// its own, so a code presented wrongly is gone too: a code works at most
// once (RFC 6749, section 4.1.2).
func (b *Business) RedeemCode(ctx context.Context, now time.Time, presented, clientID, redirectURI, verifier string) (Key, string, error) {
	id, secret, err := credential.Split(presented)
	if err != nil {
		return Key{}, "", ErrGrant
	}

	c, err := b.storer.ClaimAuthCode(ctx, id, now)
	switch {
	case errors.Is(err, ErrNotFound):
		return Key{}, "", ErrGrant
	case err != nil:
		return Key{}, "", fmt.Errorf("claiming a code: %w", err)
	case !credential.Verify(c.Hash, secret), c.ClientID != clientID, c.RedirectURI != redirectURI,
		!oauth.VerifyPKCE(verifier, c.Challenge):
		return Key{}, "", ErrGrant
	}

	p, err := b.storer.PersonByID(ctx, c.PersonID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Key{}, "", ErrGrant
	case err != nil:
		return Key{}, "", fmt.Errorf("reading people: %w", err)
	case p.Disabled:
		return Key{}, "", ErrGrant
	}

	var (
		k   Key
		key string
	)
	err = b.inTx(ctx, func(tx pgdb.DB) error {
		var err error
		k, key, err = b.createKey(ctx, tx, now, p, keyName(c.ClientName, p), c.ClientID,
			"approved through OAuth by "+p.Label())
		return err
	})
	if err != nil {
		return Key{}, "", fmt.Errorf("making the key: %w", err)
	}
	return k, key, nil
}

// keyName is "<client>, for <person>", within maxKeyName: the client's
// name is what is shortened, since it comes from the client's own
// document and the person's label is what the owner needs to see.
func keyName(client string, p Person) string {
	suffix := ", for " + p.Label()
	room := max(maxKeyName-utf8.RuneCountInString(suffix), 8)
	r := []rune(client)
	if len(r) > room {
		client = string(r[:room-1]) + "…"
	}
	name := client + suffix
	if r := []rune(name); len(r) > maxKeyName {
		name = string(r[:maxKeyName-1]) + "…"
	}
	return name
}
