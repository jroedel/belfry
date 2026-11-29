package sitebus

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/seal"
)

// A site's saved Wi-Fi passwords (docs/05, "Credentials"). An admin types
// each one once; belfry keeps it encrypted under a key outside the
// database, never shows it again to anyone, and opens it only to seal it
// to one sentinel for one stance. Claude never sees one (docs/08).

// ErrNoWiFiKey means belfry has no key to encrypt passwords with, so none
// can be saved or used.
var ErrNoWiFiKey = errors.New("belfry has no Wi-Fi password key yet, so passwords can't be saved; its operator adds one to config.toml ([wifi] key)")

// SavedPassword is a saved password as anyone may see it: which network,
// who set it and when. Never the password.
type SavedPassword struct {
	SSID       string
	SetBy      uuid.UUID
	SetByLabel string
	SetAt      time.Time
}

// StoredPassword is a saved password as it is kept.
type StoredPassword struct {
	SiteID     uuid.UUID
	SSID       string
	KeyID      string
	Nonce      []byte
	Ciphertext []byte
	SetBy      uuid.UUID
	SetAt      time.Time
}

// UseWiFiKey makes k the key passwords are encrypted with. Without one,
// none can be saved or used. Call it before belfry starts serving.
func (b *Business) UseWiFiKey(k *seal.Keyring) { b.wifiKey = k }

// CanSavePasswords reports whether belfry has a key to save passwords with.
func (b *Business) CanSavePasswords() bool { return b.wifiKey != nil }

// WiFiPasswords lists a site's saved passwords, by name only, for a person
// who may see the site.
func (b *Business) WiFiPasswords(ctx context.Context, a Access, siteID uuid.UUID) ([]SavedPassword, error) {
	if !a.CanView(siteID) {
		return nil, ErrNotFound
	}
	list, err := b.storer.WiFiPasswords(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("reading a site's Wi-Fi passwords: %w", err)
	}
	return list, nil
}

// SetWiFiPassword saves, or replaces, the password of the site's network
// ssid. Only the site's admins and owners may. It is audited as
// credential.set, naming the network and never the password.
func (b *Business) SetWiFiPassword(ctx context.Context, now time.Time, actor userbus.Person, a Access, siteID uuid.UUID, ssid, password string) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	case b.wifiKey == nil:
		return fmt.Errorf("%w: %w", ErrInvalid, ErrNoWiFiKey)
	case ssid == "" || len(ssid) > 32:
		return fmt.Errorf("%w: a network name is 1 to 32 bytes; a hidden network's is its real name", ErrInvalid)
	case !utf8.ValidString(password) || len(password) < 8 || len(password) > 128:
		return fmt.Errorf("%w: a Wi-Fi password is 8 to 128 characters", ErrInvalid)
	}

	keyID, nonce, ct, err := b.wifiKey.Seal([]byte(password), passwordData(siteID, ssid))
	if err != nil {
		return fmt.Errorf("encrypting a Wi-Fi password: %w", err)
	}

	err = b.inTx(ctx, func(tx pgdb.DB) error {
		store := b.storer.WithTx(tx)
		replaced, err := store.SetWiFiPassword(ctx, StoredPassword{
			SiteID: siteID, SSID: ssid, KeyID: keyID, Nonce: nonce, Ciphertext: ct, SetBy: actor.ID, SetAt: now,
		})
		if err != nil {
			return err
		}
		e := auditbus.Entry{
			Actor: personActor(actor), Verb: auditbus.CredentialSet, SiteID: siteID,
			ObjectType: "wifi_password", ObjectID: ssid, After: auditbus.JSON(map[string]string{"ssid": ssid}),
		}
		if replaced {
			e.Before = e.After
		}
		return b.audit.NewWithTx(tx).Record(ctx, e)
	})
	if err != nil {
		return fmt.Errorf("saving a Wi-Fi password: %w", err)
	}
	return nil
}

// RemoveWiFiPassword forgets the password of the site's network ssid. Only
// the site's admins and owners may; it is audited as credential.remove.
func (b *Business) RemoveWiFiPassword(ctx context.Context, actor userbus.Person, a Access, siteID uuid.UUID, ssid string) error {
	switch {
	case !a.CanView(siteID):
		return ErrNotFound
	case !a.CanAdmin(siteID):
		return ErrForbidden
	}

	err := b.inTx(ctx, func(tx pgdb.DB) error {
		removed, err := b.storer.WithTx(tx).DeleteWiFiPassword(ctx, siteID, ssid)
		if err != nil {
			return err
		}
		if !removed {
			return ErrNotFound
		}
		return b.audit.NewWithTx(tx).Record(ctx, auditbus.Entry{
			Actor: personActor(actor), Verb: auditbus.CredentialRemove, SiteID: siteID,
			ObjectType: "wifi_password", ObjectID: ssid, Before: auditbus.JSON(map[string]string{"ssid": ssid}),
		})
	})
	if err != nil {
		return fmt.Errorf("removing a Wi-Fi password: %w", err)
	}
	return nil
}

// HasWiFiPassword reports whether the site has a password saved for ssid,
// for the bus that says whether a proposal needs one typed; it checks no
// access.
func (b *Business) HasWiFiPassword(ctx context.Context, siteID uuid.UUID, ssid string) (bool, error) {
	_, err := b.storer.WiFiPassword(ctx, siteID, ssid)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("reading a Wi-Fi password: %w", err)
	}
	return true, nil
}

// SealWiFiPassword is the saved password of the site's network ssid,
// sealed to a sentinel's public seal key so that only it can read it; ok
// is false when none is saved. It checks no access: it is belfry's own
// step in starting a stance whose access was checked already, and its
// result is readable by the sentinel alone.
func (b *Business) SealWiFiPassword(ctx context.Context, siteID uuid.UUID, ssid string, sealKey []byte) (sealed []byte, ok bool, err error) {
	if b.wifiKey == nil {
		return nil, false, ErrNoWiFiKey
	}
	p, err := b.storer.WiFiPassword(ctx, siteID, ssid)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("reading a Wi-Fi password: %w", err)
	}

	plain, err := b.wifiKey.Open(p.KeyID, p.Nonce, p.Ciphertext, passwordData(siteID, ssid))
	if err != nil {
		return nil, false, fmt.Errorf("decrypting the password of %q: %w", ssid, err)
	}
	defer clear(plain)

	sealed, err = seal.To(sealKey, plain)
	if err != nil {
		return nil, false, fmt.Errorf("sealing a password to a sentinel: %w", err)
	}
	return sealed, true, nil
}

// passwordData is what a password's ciphertext is bound to: its site and
// network, so a row copied to another doesn't open.
func passwordData(siteID uuid.UUID, ssid string) []byte {
	return []byte(siteID.String() + "\x00" + ssid)
}
