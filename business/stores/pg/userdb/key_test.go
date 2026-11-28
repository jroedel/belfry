package userdb_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/oauth"
)

func TestAKeyWorksUntilRevoked(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	a, err := f.users.EnsurePerson(ctx, f.now, "admin.a@example.org", "Admin A")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := f.users.EnsurePerson(ctx, f.now, "admin.b@example.org", "")

	k, secret, err := f.users.CreateKey(ctx, f.now, a, "  Claude Code  ", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, userbus.KeyPrefix) || k.Name != "Claude Code" {
		t.Errorf("CreateKey = %+v, %q", k, secret)
	}

	p, got, err := f.users.AuthenticateKey(ctx, f.now.Add(time.Hour), secret)
	if err != nil || p.ID != a.ID || got.ID != k.ID || !got.LastUsedAt.Equal(f.now.Add(time.Hour)) {
		t.Fatalf("AuthenticateKey = %+v, %+v, %v", p, got, err)
	}

	for _, bad := range []string{"", secret + "x", strings.TrimPrefix(secret, userbus.KeyPrefix), userbus.KeyPrefix + "nonsense"} {
		if _, _, err := f.users.AuthenticateKey(ctx, f.now, bad); !errors.Is(err, userbus.ErrDenied) {
			t.Errorf("AuthenticateKey(%q) = %v, want ErrDenied", bad, err)
		}
	}

	// Only its own person revokes it.
	if err := f.users.RevokeKey(ctx, f.now, b, k.ID); !errors.Is(err, userbus.ErrNotFound) {
		t.Errorf("another person revoking the key = %v, want ErrNotFound", err)
	}
	if err := f.users.RevokeKey(ctx, f.now, a, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.users.AuthenticateKey(ctx, f.now, secret); !errors.Is(err, userbus.ErrDenied) {
		t.Errorf("a revoked key = %v, want ErrDenied", err)
	}

	keys, _ := f.users.Keys(ctx, a)
	if len(keys) != 1 || keys[0].Live() {
		t.Errorf("Keys = %+v, want the one, revoked", keys)
	}

	for _, v := range []auditbus.Verb{auditbus.KeyCreate, auditbus.KeyRevoke} {
		if entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: v}); len(entries) != 1 {
			t.Errorf("%d %s entries, want 1", len(entries), v)
		}
	}

	if _, _, err := f.users.CreateKey(ctx, f.now, a, " ", ""); !errors.Is(err, userbus.ErrInvalid) {
		t.Errorf("a key with no name = %v, want ErrInvalid", err)
	}
}

func TestACodeIsSpentEvenWhenPresentedWrongly(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	p, _ := f.users.EnsurePerson(ctx, f.now, "admin.a@example.org", "Admin A")

	verifier := "a-verifier-of-at-least-forty-three-characters-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	client := oauth.Client{ClientID: "https://client.example.org/c.json", ClientName: "Claude"}
	const redirect = "https://client.example.org/cb"

	code, err := f.users.IssueCode(ctx, f.now, p, client, redirect, challenge)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := f.users.RedeemCode(ctx, f.now, code, client.ClientID, redirect, verifier+"x"); !errors.Is(err, userbus.ErrGrant) {
		t.Fatalf("a wrong verifier = %v, want ErrGrant", err)
	}
	if _, _, err := f.users.RedeemCode(ctx, f.now, code, client.ClientID, redirect, verifier); !errors.Is(err, userbus.ErrGrant) {
		t.Errorf("the right verifier after a wrong one = %v, want ErrGrant: the code is spent", err)
	}

	// A fresh one works, within its five minutes and not after.
	code, _ = f.users.IssueCode(ctx, f.now, p, client, redirect, challenge)
	if _, _, err := f.users.RedeemCode(ctx, f.now.Add(6*time.Minute), code, client.ClientID, redirect, verifier); !errors.Is(err, userbus.ErrGrant) {
		t.Errorf("a code after six minutes = %v, want ErrGrant", err)
	}
	code, _ = f.users.IssueCode(ctx, f.now, p, client, redirect, challenge)
	k, key, err := f.users.RedeemCode(ctx, f.now.Add(time.Minute), code, client.ClientID, redirect, verifier)
	if err != nil || k.Name != "Claude, for Admin A <admin.a@example.org>" || k.ClientID != client.ClientID || !strings.HasPrefix(key, userbus.KeyPrefix) {
		t.Errorf("RedeemCode = %+v, %q, %v", k, key, err)
	}
}
