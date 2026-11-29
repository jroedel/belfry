package sitedb_test

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"strings"
	"testing"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/foundation/seal"
)

// A saved password is kept encrypted, named and never shown, can be
// replaced and removed by an admin, is audited without itself, and opens
// only sealed to one sentinel.
func TestAWiFiPasswordIsKeptSecret(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	access, err := f.sites.Access(ctx, f.owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	site, err := f.sites.CreateSite(ctx, f.now, f.owner, access, sitebus.NewSite{Name: "Site A"})
	if err != nil {
		t.Fatal(err)
	}
	access, _ = f.sites.Access(ctx, f.owner.ID)

	const secret = "correct horse battery"
	if err := f.sites.SetWiFiPassword(ctx, f.now, f.owner, access, site.ID, "a-hall", secret); !errors.Is(err, sitebus.ErrInvalid) || !errors.Is(err, sitebus.ErrNoWiFiKey) {
		t.Errorf("without a key = %v; want ErrNoWiFiKey", err)
	}

	k, _ := seal.NewKeyring("k1", bytes.Repeat([]byte{7}, seal.KeySize))
	f.sites.UseWiFiKey(k)

	viewer := sitebus.Access{Roles: map[uuid.UUID]sitebus.Role{site.ID: sitebus.RoleViewer}}
	if err := f.sites.SetWiFiPassword(ctx, f.now, f.owner, viewer, site.ID, "a-hall", secret); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer = %v", err)
	}
	for name, c := range map[string][2]string{
		"no network":     {"", secret},
		"a long name":    {strings.Repeat("x", 33), secret},
		"a short secret": {"a-hall", "1234567"},
	} {
		if err := f.sites.SetWiFiPassword(ctx, f.now, f.owner, access, site.ID, c[0], c[1]); !errors.Is(err, sitebus.ErrInvalid) {
			t.Errorf("%s = %v; want ErrInvalid", name, err)
		}
	}

	if err := f.sites.SetWiFiPassword(ctx, f.now, f.owner, access, site.ID, "a-hall", secret); err != nil {
		t.Fatal(err)
	}
	if err := f.sites.SetWiFiPassword(ctx, f.now, f.owner, access, site.ID, "a-hall", secret+"!"); err != nil {
		t.Fatal(err)
	}
	list, err := f.sites.WiFiPasswords(ctx, viewer, site.ID)
	if err != nil || len(list) != 1 || list[0].SSID != "a-hall" || list[0].SetByLabel != "Owner <owner@example.org>" {
		t.Fatalf("passwords = %+v, %v", list, err)
	}

	var ct []byte
	if err := f.pool.QueryRow(ctx, "SELECT ciphertext FROM wifi_password").Scan(&ct); err != nil || bytes.Contains(ct, []byte(secret)) {
		t.Errorf("the stored password is readable: %v", err)
	}
	entries, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.CredentialSet})
	if len(entries) != 2 || entries[0].Before == nil || entries[1].Before != nil {
		t.Errorf("credential.set entries = %+v; want two, the second replacing", entries)
	}
	for _, e := range entries {
		if strings.Contains(string(e.After), "horse") {
			t.Errorf("the audit holds the password: %s", e.After)
		}
	}

	// Sealed to a sentinel: only it opens it.
	sentinel, _ := ecdh.X25519().GenerateKey(nil)
	sealed, ok, err := f.sites.SealWiFiPassword(ctx, site.ID, "a-hall", sentinel.PublicKey().Bytes())
	if err != nil || !ok {
		t.Fatalf("sealing = %v, %v", ok, err)
	}
	if plain, err := seal.Open(sentinel, sealed); err != nil || string(plain) != secret+"!" {
		t.Errorf("the sentinel opened %q, %v", plain, err)
	}
	if _, ok, err := f.sites.SealWiFiPassword(ctx, site.ID, "a-guest", sentinel.PublicKey().Bytes()); ok || err != nil {
		t.Errorf("a network with no password = %v, %v", ok, err)
	}

	// A row copied to another network doesn't open there.
	if _, err := f.pool.Exec(ctx, `INSERT INTO wifi_password (site_id, ssid, key_id, nonce, ciphertext, set_by, set_at)
		SELECT site_id, 'a-guest', key_id, nonce, ciphertext, set_by, set_at FROM wifi_password`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.sites.SealWiFiPassword(ctx, site.ID, "a-guest", sentinel.PublicKey().Bytes()); !errors.Is(err, seal.ErrOpen) {
		t.Errorf("a copied row = %v; want it not to open", err)
	}

	if err := f.sites.RemoveWiFiPassword(ctx, f.owner, viewer, site.ID, "a-hall"); !errors.Is(err, sitebus.ErrForbidden) {
		t.Errorf("a viewer removing = %v", err)
	}
	if err := f.sites.RemoveWiFiPassword(ctx, f.owner, access, site.ID, "a-hall"); err != nil {
		t.Fatal(err)
	}
	if err := f.sites.RemoveWiFiPassword(ctx, f.owner, access, site.ID, "a-hall"); !errors.Is(err, sitebus.ErrNotFound) {
		t.Errorf("removing it twice = %v", err)
	}
	if n, _ := f.audit.List(ctx, auditbus.Filter{Verb: auditbus.CredentialRemove}); len(n) != 1 {
		t.Errorf("%d credential.remove entries; want 1", len(n))
	}
}
