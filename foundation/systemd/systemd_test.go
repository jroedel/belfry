// Linux only: what these install is systemd's, and the modes they check
// are Unix ones.

//go:build linux

package systemd_test

import (
	"os"
	"slices"
	"testing"

	"github.com/jroedel/belfry/foundation/oscmd"
	"github.com/jroedel/belfry/foundation/systemd"
)

func TestUnitsAreWrittenOnlyWhenChanged(t *testing.T) {
	rec := &oscmd.Recorder{}
	u := systemd.Units{Dir: t.TempDir() + "/system", Run: rec}

	for i, want := range []bool{true, false} {
		changed, err := u.Write("a.service", []byte("[Service]\n"))
		if err != nil || changed != want {
			t.Errorf("write %d = %v, %v; want changed %v", i, changed, err, want)
		}
	}
	if changed, _ := u.Write("a.service", []byte("[Service]\nType=oneshot\n")); !changed {
		t.Error("new text was not written")
	}
	if info, err := os.Stat(u.Path("a.service")); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("unit file %v, %v", info, err)
	}
	if !u.Exists("a.service") || u.Exists("b.service") {
		t.Error("Exists is wrong")
	}

	if err := u.Remove("a.service", "b.service"); err != nil {
		t.Errorf("removing one there and one not = %v", err)
	}
	if u.Exists("a.service") {
		t.Error("not removed")
	}

	if err := u.Ctl(t.Context(), "daemon-reload"); err != nil || !slices.Equal(rec.Calls(), []string{"systemctl daemon-reload"}) {
		t.Errorf("ctl = %v, ran %v", err, rec.Calls())
	}
}
