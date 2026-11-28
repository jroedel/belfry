package wire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Every request under /v1/sentinel/ carries
//
//	Authorization: Belfry-Ed25519 id=<sentinel>,ts=<unix seconds>,sig=<base64url>
//
// where sig is the sentinel's Ed25519 signature over
//
//	belfry-request-v1 \n METHOD \n PATH?QUERY \n TS \n hex(sha256(body))
//
// The body is hashed as sent, compressed if it was, so belfry checks the
// signature before it decompresses anything: a stranger's body costs a hash,
// not a gunzip. The first line keeps the signature from meaning anything in
// any other context the key might ever sign. belfry refuses a timestamp
// more than MaxSkew from its own clock (docs/05, "Reaching belfry").
//
// A replay inside that window is harmless by design: a batch is deduplicated
// by its sequence numbers and an acknowledgement says the same thing twice.

// AuthScheme is the Authorization header's scheme.
const AuthScheme = "Belfry-Ed25519"

// MaxSkew is how far a request's timestamp may be from belfry's clock.
const MaxSkew = 5 * time.Minute

// ErrBadSignature covers every way a request's signature can be wrong. Which
// one is logged, never answered.
var ErrBadSignature = errors.New("the request's signature is not valid")

func signingString(method, pathQuery string, ts int64, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("belfry-request-v1\n" + method + "\n" + pathQuery + "\n" +
		strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(sum[:]))
}

// Sign is the Authorization header for a request from sentinel id, made at
// at, whose body is body as it will be sent.
func Sign(key ed25519.PrivateKey, id string, at time.Time, method, pathQuery string, body []byte) string {
	ts := at.Unix()
	sig := ed25519.Sign(key, signingString(method, pathQuery, ts, body))

	return fmt.Sprintf("%s id=%s,ts=%d,sig=%s", AuthScheme, id, ts, base64.RawURLEncoding.EncodeToString(sig))
}

// Signature is a parsed Authorization header, not yet checked.
type Signature struct {
	ID  string
	At  time.Time
	sig []byte
}

// ParseAuthorization reads an Authorization header.
func ParseAuthorization(header string) (Signature, error) {
	scheme, params, ok := strings.Cut(header, " ")
	if !ok || scheme != AuthScheme {
		return Signature{}, fmt.Errorf("%w: not a %s header", ErrBadSignature, AuthScheme)
	}

	var (
		s    Signature
		seen = map[string]bool{}
	)
	for part := range strings.SplitSeq(params, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || seen[k] {
			return Signature{}, fmt.Errorf("%w: %q is malformed", ErrBadSignature, part)
		}
		seen[k] = true

		switch k {
		case "id":
			s.ID = v
		case "ts":
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return Signature{}, fmt.Errorf("%w: ts: %w", ErrBadSignature, err)
			}
			s.At = time.Unix(ts, 0).UTC()
		case "sig":
			sig, err := base64.RawURLEncoding.DecodeString(v)
			if err != nil || len(sig) != ed25519.SignatureSize {
				return Signature{}, fmt.Errorf("%w: sig is not an Ed25519 signature", ErrBadSignature)
			}
			s.sig = sig
		}
	}

	if s.ID == "" || s.At.IsZero() || s.sig == nil {
		return Signature{}, fmt.Errorf("%w: id, ts and sig are all needed", ErrBadSignature)
	}

	return s, nil
}

// Verify checks the signature against the sentinel's key, the request, and
// the clock.
func (s Signature) Verify(key ed25519.PublicKey, now time.Time, method, pathQuery string, body []byte) error {
	if skew := now.Sub(s.At); skew > MaxSkew || skew < -MaxSkew {
		return fmt.Errorf("%w: its time is %s from belfry's", ErrBadSignature, skew.Round(time.Second))
	}

	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signingString(method, pathQuery, s.At.Unix(), body), s.sig) {
		return fmt.Errorf("%w: it doesn't match the sentinel's key", ErrBadSignature)
	}

	return nil
}
