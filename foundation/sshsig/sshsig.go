// Package sshsig checks a signature made by `ssh-keygen -Y sign` with an
// Ed25519 key: the SSHSIG format of OpenSSH's PROTOCOL.sshsig.
//
// Written with the standard library rather than golang.org/x/crypto/ssh,
// because checking one key type's signature is a page of parsing, and a
// dependency would bring the rest of SSH with it. Only what a release needs
// is accepted: an Ed25519 key, signature version 1, and a message hashed
// with SHA-512 or SHA-256.
//
// This is a foundation leaf: it knows signatures, not releases.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	magic      = "SSHSIG"
	keyType    = "ssh-ed25519"
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
)

// ErrBad covers every way a signature can fail to check, wrapping the
// particular reason.
var ErrBad = errors.New("the signature does not check")

// ParsePublicKey reads an Ed25519 public key as it appears in an
// authorized_keys or allowed_signers line: the base64 of its SSH wire form,
// the field after "ssh-ed25519".
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("the key is not base64: %w", err)
	}
	return parseKey(blob)
}

func parseKey(blob []byte) (ed25519.PublicKey, error) {
	r := reader{b: blob}
	kind, key := r.str(), r.str()
	switch {
	case r.err != nil || len(r.b) != 0:
		return nil, errors.New("the key is not an SSH public key")
	case string(kind) != keyType:
		return nil, fmt.Errorf("the key is %q; only %s is accepted", kind, keyType)
	case len(key) != ed25519.PublicKeySize:
		return nil, fmt.Errorf("the %s key is %d bytes, not %d", keyType, len(key), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(bytes.Clone(key)), nil
}

// Verify checks that armored, as `ssh-keygen -Y sign -n namespace` writes
// it, is key's signature over msg in that namespace. The namespace is part
// of what is signed, so a signature made for another purpose with the same
// key doesn't check here.
func Verify(key ed25519.PublicKey, namespace string, msg, armored []byte) error {
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: the key is %d bytes, not %d", ErrBad, len(key), ed25519.PublicKeySize)
	}

	blob, err := unarmor(armored)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBad, err)
	}

	r := reader{b: blob}
	if string(r.next(len(magic))) != magic {
		return fmt.Errorf("%w: it is not an SSH signature", ErrBad)
	}
	version := r.u32()
	pub := r.str()
	ns := r.str()
	reserved := r.str()
	hashAlg := r.str()
	sigBlob := r.str()
	switch {
	case r.err != nil || len(r.b) != 0:
		return fmt.Errorf("%w: it is cut short or has more after it", ErrBad)
	case version != 1:
		return fmt.Errorf("%w: it is signature version %d; only 1 is known", ErrBad, version)
	case string(ns) != namespace:
		return fmt.Errorf("%w: it was made for %q, not %q", ErrBad, ns, namespace)
	}

	signer, err := parseKey(pub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBad, err)
	}
	if !signer.Equal(key) {
		return fmt.Errorf("%w: it was made with another key", ErrBad)
	}

	var digest []byte
	switch string(hashAlg) {
	case "sha512":
		sum := sha512.Sum512(msg)
		digest = sum[:]
	case "sha256":
		sum := sha256.Sum256(msg)
		digest = sum[:]
	default:
		return fmt.Errorf("%w: it hashes with %q", ErrBad, hashAlg)
	}

	sr := reader{b: sigBlob}
	kind, sig := sr.str(), sr.str()
	switch {
	case sr.err != nil || len(sr.b) != 0 || string(kind) != keyType || len(sig) != ed25519.SignatureSize:
		return fmt.Errorf("%w: it holds no %s signature", ErrBad, keyType)
	}

	if !ed25519.Verify(key, SignedData(namespace, string(reserved), string(hashAlg), digest), sig) {
		return fmt.Errorf("%w: the message is not what was signed", ErrBad)
	}
	return nil
}

// SignedData is what an SSHSIG signature is made over: the magic, the
// namespace, the reserved field, the hash's name and the message's hash.
// Exported for tests that sign.
func SignedData(namespace, reserved, hashAlg string, digest []byte) []byte {
	var b []byte
	b = append(b, magic...)
	b = appendStr(b, []byte(namespace))
	b = appendStr(b, []byte(reserved))
	b = appendStr(b, []byte(hashAlg))
	b = appendStr(b, digest)
	return b
}

// Armor is the blob of a signature made by key over data, armored as
// ssh-keygen writes it. For tests that sign; a release is signed by
// ssh-keygen itself.
func Armor(pub ed25519.PublicKey, namespace, hashAlg string, sig []byte) []byte {
	var b []byte
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = appendStr(b, appendStr(appendStr(nil, []byte(keyType)), pub))
	b = appendStr(b, []byte(namespace))
	b = appendStr(b, nil)
	b = appendStr(b, []byte(hashAlg))
	b = appendStr(b, appendStr(appendStr(nil, []byte(keyType)), sig))

	enc := base64.StdEncoding.EncodeToString(b)
	out := []byte(armorBegin + "\n")
	for len(enc) > 70 {
		out = append(append(out, enc[:70]...), '\n')
		enc = enc[70:]
	}
	return append(out, enc+"\n"+armorEnd+"\n"...)
}

func unarmor(armored []byte) ([]byte, error) {
	text := strings.TrimSpace(string(armored))
	body, ok := strings.CutPrefix(text, armorBegin)
	if !ok {
		return nil, errors.New("it doesn't start with " + armorBegin)
	}
	body, ok = strings.CutSuffix(body, armorEnd)
	if !ok {
		return nil, errors.New("it doesn't end with " + armorEnd)
	}
	blob, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, fmt.Errorf("it is not base64: %w", err)
	}
	return blob, nil
}

func appendStr(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// reader reads SSH wire-format fields, remembering the first failure.
type reader struct {
	b   []byte
	err error
}

func (r *reader) next(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errors.New("short")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u32() uint32 {
	b := r.next(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err != nil || uint64(n) > uint64(len(r.b)) {
		r.err = errors.New("short")
		return nil
	}
	return r.next(int(n))
}
