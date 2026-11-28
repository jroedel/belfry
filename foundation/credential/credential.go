// Package credential mints and checks the two-part secrets belfry hands out:
// session cookies, invitation links, and later enrolment and MCP keys.
//
// Moved from belfry's userbus, which copied it from drop-in forms, when
// invitations became the second user. The reasoning is drop-in forms':
//
// A credential is always two parts, an identifier and a secret, presented
// together as "<id>.<secret>". The identifier is what gets looked up: it is
// indexed, and safe to log. The secret is never stored, only a SHA-256 of
// it, and it is compared in constant time. Without the split, finding a
// credential would mean storing the secret searchably or hashing against
// every row. And a leaked identifier on its own authorises nothing.
package credential

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"uuid"
)

// ErrMalformed means a presented credential is not even the right shape. It
// is never told apart from a wrong secret anywhere a person can see.
var ErrMalformed = errors.New("not a credential")

// Hash is a SHA-256 of a machine-made secret. A plain hash rather than a
// password KDF: every secret it is used for comes from crypto/rand with at
// least 128 bits, or is single-use and short-lived (sign-in codes), so there
// is nothing for a KDF's cost to protect. A human-chosen secret must never
// use this.
func Hash(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// Verify reports whether presented is the secret stored was made from, in
// constant time.
func Verify(stored []byte, presented string) bool {
	return subtle.ConstantTimeCompare(stored, Hash(presented)) == 1
}

// Credential is an identifier and a secret, handed out once. Only ID and
// Hash are stored.
type Credential struct {
	ID     uuid.UUID
	Secret string
	Hash   []byte
}

// Mint makes a new credential.
func Mint() Credential {
	// rand.Text: at least 128 bits, base32, safe in a cookie or a URL path
	// with no escaping.
	secret := rand.Text()

	return Credential{ID: uuid.NewV7(), Secret: secret, Hash: Hash(secret)}
}

// String is what the holder is given. A dot appears in neither a UUID nor
// base32, so splitting is unambiguous.
func (c Credential) String() string { return c.ID.String() + "." + c.Secret }

// Split reads a presented credential into its identifier and secret.
func Split(presented string) (uuid.UUID, string, error) {
	rawID, secret, found := strings.Cut(presented, ".")
	if !found {
		return uuid.UUID{}, "", fmt.Errorf("%w: it has no separator", ErrMalformed)
	}

	id, err := uuid.Parse(rawID)
	if err != nil {
		return uuid.UUID{}, "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	// A floor rather than an exact length: rand.Text may grow in a future Go
	// release, and credentials minted by an older binary must keep working.
	if len(secret) < 20 {
		return uuid.UUID{}, "", fmt.Errorf("%w: the secret is too short to be one", ErrMalformed)
	}

	return id, secret, nil
}
