package userbus

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"uuid"
)

// Copied from drop-in forms' userbus, whose reasoning holds here unchanged:
//
// A credential is always two parts, an identifier and a secret, presented
// together as "<id>.<secret>". The identifier is what gets looked up: it is
// indexed, and safe to log. The secret is never stored, only a SHA-256 of
// it, and it is compared in constant time. Without the split, finding a
// credential would mean storing the secret searchably or hashing against
// every row. And a leaked identifier on its own authorises nothing.

// ErrMalformed means a presented credential is not even the right shape. It
// is never told apart from a wrong secret anywhere a person can see.
var ErrMalformed = errors.New("not a credential")

// secretHash is a SHA-256 of a machine-made secret. A plain hash rather than
// a password KDF: every secret here comes from crypto/rand with at least 128
// bits (sessions) or is single-use and short-lived (codes), so there is
// nothing for a KDF's cost to protect. A human-chosen secret must never use
// this.
type secretHash []byte

func hashSecret(secret string) secretHash {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

func verifySecret(stored secretHash, presented string) bool {
	return subtle.ConstantTimeCompare(stored, hashSecret(presented)) == 1
}

// credential is an identifier and a secret, handed out once.
type credential struct {
	id     uuid.UUID
	secret string
	hash   secretHash
}

func mintCredential() credential {
	// rand.Text: at least 128 bits, base32, safe in a cookie with no
	// escaping.
	secret := rand.Text()

	return credential{id: uuid.NewV7(), secret: secret, hash: hashSecret(secret)}
}

// String is what the holder is given. A dot appears in neither a UUID nor
// base32, so splitting is unambiguous.
func (c credential) String() string { return c.id.String() + "." + c.secret }

func splitCredential(presented string) (uuid.UUID, string, error) {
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
