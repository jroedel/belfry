// Package systemd writes unit files and asks systemctl to act on them.
//
// It is the plain file and command work, with no opinion about what the
// units say: the caller writes their text. Units are written only when
// their text changed, through a temporary file and a rename, so systemd
// never reads half of one.
//
// This is a foundation leaf: it knows systemd, not sentinels.
package systemd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/jroedel/belfry/foundation/oscmd"
)

// Dir is where units installed by an administrator live.
const Dir = "/etc/systemd/system"

// Units is a folder of unit files and the systemctl that reads it.
type Units struct {
	Dir string
	Run oscmd.Runner
}

// Path is where the unit name lives.
func (u Units) Path(name string) string { return filepath.Join(u.Dir, name) }

// Exists reports whether the unit file is there.
func (u Units) Exists(name string) bool {
	_, err := os.Lstat(u.Path(name))
	return err == nil
}

// Write puts text in the unit file name, and reports whether that changed
// anything; after a change, systemd needs a Reload to see it.
func (u Units) Write(name string, text []byte) (bool, error) {
	path := u.Path(name)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, text) {
		return false, nil
	}

	if err := os.MkdirAll(u.Dir, 0o755); err != nil {
		return false, err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, text, 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// Remove deletes the unit files named; one already gone is not an error.
func (u Units) Remove(names ...string) error {
	var errs []error
	for _, n := range names {
		if err := os.Remove(u.Path(n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Ctl runs systemctl with args.
func (u Units) Ctl(ctx context.Context, args ...string) error {
	if err := u.Run.Run(ctx, "systemctl", args...); err != nil {
		return fmt.Errorf("systemd refused: %w", err)
	}
	return nil
}
