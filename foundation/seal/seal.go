// Package seal keeps small secrets: at rest, encrypted under a named key
// (Keyring), and in transit to one holder of an X25519 key, readable by it
// alone (To and Open).
//
// Encrypting at rest is AES-256-GCM, with a fresh random nonce for each
// secret and the caller's additional data bound in, so a ciphertext copied
// to another row doesn't open there. The key's name is kept beside each
// secret, so a second key can be added and the first retired without
// re-encrypting everything at once.
//
// Sealing to a key is NaCl's anonymous sealed box (golang.org/x/crypto's
// nacl/box.SealAnonymous): an ephemeral X25519 key, so whoever seals needs
// only the recipient's public key and keeps nothing that could open it.
//
// This is a foundation leaf: it knows keys, not sentinels or networks.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

// KeySize is the size of a Keyring's key: AES-256.
const KeySize = 32

// ErrOpen is a secret that doesn't open: the wrong key, the wrong
// additional data, or damaged.
var ErrOpen = errors.New("the secret doesn't open with this key")

// Keyring encrypts secrets at rest under its current key, and decrypts
// under any key it holds.
type Keyring struct {
	current string
	keys    map[string]cipher.AEAD
}

// NewKeyring is a keyring whose current key is key, named id.
func NewKeyring(id string, key []byte) (*Keyring, error) {
	k := &Keyring{keys: map[string]cipher.AEAD{}}
	if err := k.Add(id, key); err != nil {
		return nil, err
	}
	k.current = id
	return k, nil
}

// Add adds a key that only decrypts: one retired, whose secrets haven't
// all been encrypted again under the current one.
func (k *Keyring) Add(id string, key []byte) error {
	switch {
	case id == "":
		return errors.New("a key needs a name")
	case len(key) != KeySize:
		return fmt.Errorf("a key is %d bytes, not %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	k.keys[id] = aead
	return nil
}

// Current is the name of the key Seal uses.
func (k *Keyring) Current() string { return k.current }

// Seal encrypts plain under the current key, bound to ad, and returns the
// key's name, the nonce and the ciphertext.
func (k *Keyring) Seal(plain, ad []byte) (keyID string, nonce, ciphertext []byte, err error) {
	aead := k.keys[k.current]
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", nil, nil, err
	}
	return k.current, nonce, aead.Seal(nil, nonce, plain, ad), nil
}

// Open decrypts what Seal encrypted under keyID with ad.
func (k *Keyring) Open(keyID string, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, ok := k.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: no key named %q", ErrOpen, keyID)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, ErrOpen
	}
	plain, err := aead.Open(nil, nonce, ciphertext, ad)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// To seals msg so that only the holder of the X25519 private key whose
// public key is pub can open it.
func To(pub, msg []byte) ([]byte, error) {
	if _, err := ecdh.X25519().NewPublicKey(pub); err != nil {
		return nil, fmt.Errorf("not an X25519 public key: %w", err)
	}
	return box.SealAnonymous(nil, msg, (*[32]byte)(pub), rand.Reader)
}

// Open opens what To sealed, with the private key.
func Open(priv *ecdh.PrivateKey, sealed []byte) ([]byte, error) {
	if priv.Curve() != ecdh.X25519() {
		return nil, errors.New("not an X25519 private key")
	}
	msg, ok := box.OpenAnonymous(nil, sealed, (*[32]byte)(priv.PublicKey().Bytes()), (*[32]byte)(priv.Bytes()))
	if !ok {
		return nil, ErrOpen
	}
	return msg, nil
}
