// Package sentinel is the sentinel's runner: it enrols, gathers what its
// sources report into the outbox, and sends the outbox to belfry (docs/04,
// docs/05).
package sentinel

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/jroedel/belfry/business/wire"
)

// identityFile is the sentinel's identity in its state directory.
const identityFile = "identity.json"

// ErrNotEnrolled means the state directory holds no identity.
var ErrNotEnrolled = errors.New("this sentinel is not enrolled; run sentinel enrol with a code from belfry's console")

// Identity is who the sentinel is to belfry, and its private keys.
//
// It is kept in a file readable only by its owner, in the state directory.
// docs/05 puts the keys in the operating system's credential store
// (systemd credentials, DPAPI), which `sentinel install` will do; a
// sentinel run by hand, for development and fixture mode, has no service
// around it to hand it credentials, so the file is what it has.
type Identity struct {
	Sentinel string        `json:"sentinel"`
	Site     string        `json:"site"`
	Name     string        `json:"name"`
	Hub      string        `json:"hub"`
	SignKey  []byte        `json:"sign_key"`
	SealKey  []byte        `json:"seal_key"`
	Settings wire.Settings `json:"settings"`
}

// Signer is the private signing key.
func (id Identity) Signer() ed25519.PrivateKey { return ed25519.PrivateKey(id.SignKey) }

// newKeys makes the two key pairs enrolment presents.
func newKeys() (ed25519.PrivateKey, *ecdh.PrivateKey, error) {
	_, sign, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	seal, err := ecdh.X25519().GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	return sign, seal, nil
}

// LoadIdentity reads the identity from dir.
func LoadIdentity(dir string) (Identity, error) {
	b, err := os.ReadFile(filepath.Join(dir, identityFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Identity{}, ErrNotEnrolled
	case err != nil:
		return Identity{}, err
	}

	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return Identity{}, fmt.Errorf("%s is damaged: %w", filepath.Join(dir, identityFile), err)
	}
	if len(id.SignKey) != ed25519.PrivateKeySize || id.Sentinel == "" {
		return Identity{}, fmt.Errorf("%s is incomplete; enrol this sentinel again", filepath.Join(dir, identityFile))
	}
	return id, nil
}

// save writes the identity to dir, readable only by its owner, replacing any
// other in one rename so a crash never leaves half of one.
func (id Identity) save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	b, err := json.Marshal(id)
	if err != nil {
		return err
	}

	tmp := filepath.Join(dir, identityFile+".new")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, identityFile))
}
