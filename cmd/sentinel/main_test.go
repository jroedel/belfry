package main

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/jroedel/belfry/app/sentinel"
)

// The release workflow's gate matches this line with
// "sentinel $version linux/amd64 "*" $want".
func TestVersionLine(t *testing.T) {
	version, releaseKey = "v1.2.3", "AAAAC3NzaC1lZDI1NTE5AAAAIGnBHpWfbaa9V0hEU4ziPYRKa7z/A1dMdIs0nL1WjUhl"
	t.Cleanup(func() { version, releaseKey = "v0.0.0-dev", "" })

	var out bytes.Buffer
	if err := run([]string{"version"}, &out, &out); err != nil {
		t.Fatal(err)
	}

	got := strings.TrimSpace(out.String())
	prefix := "sentinel v1.2.3 " + runtime.GOOS + "/" + runtime.GOARCH + " "
	if !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, " SHA256:"+strings.TrimPrefix(fingerprint(releaseKey), "SHA256:")) {
		t.Errorf("version line %q", got)
	}
	if fp := fingerprint(releaseKey); len(fp) != len("SHA256:")+43 {
		t.Errorf("fingerprint %q is not an SSH SHA256 fingerprint", fp)
	}
	if fingerprint("") != "none" {
		t.Error("a build with no key claims one")
	}
}

// Without a fixture, run starts the real probes, which only an enrolled
// sentinel does; this one never gets that far, so nothing is probed.
func TestRunBeforeEnrolmentSaysSo(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"run", "--state", t.TempDir()}, &out, &out)
	if !errors.Is(err, sentinel.ErrNotEnrolled) {
		t.Errorf("run before enrolment = %v, want ErrNotEnrolled", err)
	}
}
