package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"os"
	"testing"

	"github.com/jroedel/belfry/foundation/sshsig"
)

// testdata holds a SHA256SUMS signed by ssh-keygen itself, as the release
// workflow signs one (`ssh-keygen -Y sign -n belfry-release`), with a key
// made for this test and thrown away; only its public half is kept.
func golden(t *testing.T) (ed25519.PublicKey, []byte, []byte) {
	t.Helper()
	b64, err := os.ReadFile("testdata/key.b64")
	if err != nil {
		t.Fatal(err)
	}
	key, err := sshsig.ParsePublicKey(string(b64))
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := os.ReadFile("testdata/SHA256SUMS")
	sig, _ := os.ReadFile("testdata/SHA256SUMS.sig")
	return key, msg, sig
}

func TestWhatSSHKeygenSignsChecks(t *testing.T) {
	key, msg, sig := golden(t)
	if err := sshsig.Verify(key, "belfry-release", msg, sig); err != nil {
		t.Fatalf("ssh-keygen's own signature: %v", err)
	}
}

func TestWhatDoesNotCheck(t *testing.T) {
	key, msg, sig := golden(t)
	other, _, _ := ed25519.GenerateKey(nil)

	tampered := bytes.Clone(msg)
	tampered[0] ^= 1

	for name, err := range map[string]error{
		"another message":   sshsig.Verify(key, "belfry-release", tampered, sig),
		"another namespace": sshsig.Verify(key, "file", msg, sig),
		"another key":       sshsig.Verify(other, "belfry-release", msg, sig),
		"cut short":         sshsig.Verify(key, "belfry-release", msg, sig[:len(sig)/2]),
		"not armored":       sshsig.Verify(key, "belfry-release", msg, []byte("c2lnbmF0dXJl")),
		"empty":             sshsig.Verify(key, "belfry-release", msg, nil),
		"a short key":       sshsig.Verify(key[:16], "belfry-release", msg, sig),
	} {
		if !errors.Is(err, sshsig.ErrBad) {
			t.Errorf("%s = %v; want ErrBad", name, err)
		}
	}
}

// What this package signs for tests is what it checks, and so is a
// signature claiming another key inside the blob.
func TestATestSignatureChecks(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	msg := []byte("abc  sentinel-linux-arm64\n")
	digest := sha512.Sum512(msg)
	sig := ed25519.Sign(priv, sshsig.SignedData("belfry-release", "", "sha512", digest[:]))

	if err := sshsig.Verify(pub, "belfry-release", msg, sshsig.Armor(pub, "belfry-release", "sha512", sig)); err != nil {
		t.Fatal(err)
	}

	// The blob names another key than the one asked about.
	other, _, _ := ed25519.GenerateKey(nil)
	if err := sshsig.Verify(pub, "belfry-release", msg, sshsig.Armor(other, "belfry-release", "sha512", sig)); !errors.Is(err, sshsig.ErrBad) {
		t.Errorf("a blob naming another key = %v; want ErrBad", err)
	}
	// A hash nobody uses.
	if err := sshsig.Verify(pub, "belfry-release", msg, sshsig.Armor(pub, "belfry-release", "md5", sig)); !errors.Is(err, sshsig.ErrBad) {
		t.Errorf("md5 = %v; want ErrBad", err)
	}
}

func TestParsePublicKey(t *testing.T) {
	if _, err := sshsig.ParsePublicKey("not base64!"); err == nil {
		t.Error("garbage was a key")
	}
	// An RSA key's wire form starts with "ssh-rsa".
	rsa := base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 7}, "ssh-rsa"...))
	if _, err := sshsig.ParsePublicKey(rsa); err == nil {
		t.Error("an RSA key was accepted")
	}
}
