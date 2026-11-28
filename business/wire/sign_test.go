package wire_test

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

func TestSignAndVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	body := []byte(`{"items":[]}`)

	header := wire.Sign(priv, "s1", now, "POST", wire.PathBatch, body)

	sig, err := wire.ParseAuthorization(header)
	if err != nil || sig.ID != "s1" || !sig.At.Equal(now) {
		t.Fatalf("ParseAuthorization(%q) = %+v, %v", header, sig, err)
	}
	if err := sig.Verify(pub, now.Add(time.Minute), "POST", wire.PathBatch, body); err != nil {
		t.Fatalf("a good signature: %v", err)
	}

	otherPub, _, _ := ed25519.GenerateKey(nil)
	for name, check := range map[string]error{
		"another body":   sig.Verify(pub, now, "POST", wire.PathBatch, []byte(`{}`)),
		"another path":   sig.Verify(pub, now, "POST", wire.PathAck, body),
		"another method": sig.Verify(pub, now, "PUT", wire.PathBatch, body),
		"another key":    sig.Verify(otherPub, now, "POST", wire.PathBatch, body),
		"too late":       sig.Verify(pub, now.Add(6*time.Minute), "POST", wire.PathBatch, body),
		"too early":      sig.Verify(pub, now.Add(-6*time.Minute), "POST", wire.PathBatch, body),
	} {
		if !errors.Is(check, wire.ErrBadSignature) {
			t.Errorf("%s: %v; want ErrBadSignature", name, check)
		}
	}
}

func TestParseAuthorizationRefusesMalformed(t *testing.T) {
	for _, h := range []string{
		"",
		"Bearer abc",
		"Belfry-Ed25519 id=s1,ts=1",
		"Belfry-Ed25519 id=s1,ts=x,sig=AAAA",
		"Belfry-Ed25519 id=s1,id=s2,ts=1,sig=AAAA",
		"Belfry-Ed25519 id=s1,ts=1,sig=AAAA",
	} {
		if _, err := wire.ParseAuthorization(h); !errors.Is(err, wire.ErrBadSignature) {
			t.Errorf("ParseAuthorization(%q) = %v; want ErrBadSignature", h, err)
		}
	}
}

func TestACommandOfAnUnknownKindStillDecodes(t *testing.T) {
	var ans wire.CommandsAnswer
	body := `{"commands": [{"id": "1", "kind": "stance.later", "body": {}}, {"id": "2", "kind": "settings.update", "body": {}}]}`
	if err := json.Unmarshal([]byte(body), &ans); err != nil {
		t.Fatalf("an answer with an unknown command kind didn't decode: %v", err)
	}

	unknown, known := ans.Commands[0].Kind, ans.Commands[1].Kind
	if unknown.IsZero() || unknown.Equal(wire.CommandSettings) || unknown.String() != "stance.later" || !known.Equal(wire.CommandSettings) {
		t.Errorf("decoded kinds = %q, %q", unknown, known)
	}
}
