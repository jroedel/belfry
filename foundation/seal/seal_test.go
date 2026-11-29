package seal_test

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"testing"

	"github.com/jroedel/belfry/foundation/seal"
)

func TestAKeyringOpensOnlyWhatItSealedForTheSameData(t *testing.T) {
	k1, err := seal.NewKeyring("k1", bytes.Repeat([]byte{1}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	id, nonce, ct, err := k1.Seal([]byte("correct horse"), []byte("site A/home"))
	if err != nil || id != "k1" {
		t.Fatalf("Seal = %q, %v", id, err)
	}
	if bytes.Contains(ct, []byte("correct horse")) {
		t.Error("the ciphertext holds the secret")
	}
	if plain, err := k1.Open(id, nonce, ct, []byte("site A/home")); err != nil || string(plain) != "correct horse" {
		t.Errorf("Open = %q, %v", plain, err)
	}
	if _, err := k1.Open(id, nonce, ct, []byte("site A/guest")); !errors.Is(err, seal.ErrOpen) {
		t.Errorf("with other data = %v; want ErrOpen", err)
	}
	if _, err := k1.Open("k0", nonce, ct, []byte("site A/home")); !errors.Is(err, seal.ErrOpen) {
		t.Errorf("under an unknown key = %v; want ErrOpen", err)
	}

	// A new key encrypts; the old one still decrypts once added.
	k2, _ := seal.NewKeyring("k2", bytes.Repeat([]byte{2}, seal.KeySize))
	if err := k2.Add("k1", bytes.Repeat([]byte{1}, seal.KeySize)); err != nil {
		t.Fatal(err)
	}
	if plain, err := k2.Open("k1", nonce, ct, []byte("site A/home")); err != nil || string(plain) != "correct horse" {
		t.Errorf("an older key = %q, %v", plain, err)
	}
	if id, _, _, _ := k2.Seal([]byte("x"), nil); id != "k2" {
		t.Errorf("sealed under %q; want k2", id)
	}

	for name, key := range map[string][]byte{"short": make([]byte, 16), "none": nil} {
		if _, err := seal.NewKeyring("k", key); err == nil {
			t.Errorf("a %s key was accepted", name)
		}
	}
}

func TestOnlyTheRecipientOpensASealedSecret(t *testing.T) {
	recipient, _ := ecdh.X25519().GenerateKey(nil)
	other, _ := ecdh.X25519().GenerateKey(nil)

	sealed, err := seal.To(recipient.PublicKey().Bytes(), []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if msg, err := seal.Open(recipient, sealed); err != nil || string(msg) != "correct horse" {
		t.Errorf("the recipient opened %q, %v", msg, err)
	}
	if _, err := seal.Open(other, sealed); !errors.Is(err, seal.ErrOpen) {
		t.Errorf("another key opened it: %v", err)
	}
	if _, err := seal.To(make([]byte, 31), []byte("x")); err == nil {
		t.Error("a 31-byte public key was accepted")
	}
}
