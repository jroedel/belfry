package selfupdate_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/jroedel/belfry/foundation/selfupdate"
	"github.com/jroedel/belfry/foundation/sshsig"
)

const (
	asset     = "prog-linux-arm64"
	namespace = "test-release"
	repo      = "owner/prog"
)

// release is what the fake GitHub publishes.
type release struct {
	tag               string
	draft, prerelease bool
	binary            []byte
	sums              []byte // nil: made from binary
	sig               []byte // nil: signed with key
	noSig             bool
	key               ed25519.PrivateKey
}

// github serves rel as the latest release, or 404 when it is nil, and
// counts what was fetched.
type github struct {
	rel     *release
	fetched map[string]int
}

func (g *github) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.fetched[r.URL.Path]++
	if g.rel == nil {
		http.NotFound(w, r)
		return
	}
	rel := g.rel
	sums := rel.sums
	if sums == nil {
		sum := sha256.Sum256(rel.binary)
		sums = fmt.Appendf(nil, "%s  %s\n%s  other-asset\n", hex.EncodeToString(sum[:]), asset, strings.Repeat("0", 64))
	}
	sig := rel.sig
	if sig == nil {
		digest := sha512.Sum512(sums)
		raw := ed25519.Sign(rel.key, sshsig.SignedData(namespace, "", "sha512", digest[:]))
		sig = sshsig.Armor(rel.key.Public().(ed25519.PublicKey), namespace, "sha512", raw)
	}

	base := "http://" + r.Host
	switch r.URL.Path {
	case "/repos/" + repo + "/releases/latest":
		assets := []map[string]string{
			{"name": asset, "browser_download_url": base + "/dl/" + asset},
			{"name": "SHA256SUMS", "browser_download_url": base + "/dl/SHA256SUMS"},
		}
		if !rel.noSig {
			assets = append(assets, map[string]string{"name": "SHA256SUMS.sig", "browser_download_url": base + "/dl/SHA256SUMS.sig"})
		}
		b, _ := json.Marshal(map[string]any{"tag_name": rel.tag, "draft": rel.draft, "prerelease": rel.prerelease, "assets": assets})
		w.Write(b)
	case "/dl/" + asset:
		w.Write(rel.binary)
	case "/dl/SHA256SUMS":
		w.Write(sums)
	case "/dl/SHA256SUMS.sig":
		w.Write(sig)
	default:
		http.NotFound(w, r)
	}
}

func setup(t *testing.T, current string, rel *release) (*selfupdate.Checker, *github, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	if rel != nil && rel.key == nil {
		rel.key = priv
	}
	g := &github{rel: rel, fetched: map[string]int{}}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)

	c, err := selfupdate.New(selfupdate.Config{
		Current: current, Key: pub, Namespace: namespace,
		Repository: repo, API: srv.URL, Asset: asset, HTTP: srv.Client(),
		Refused: []string{"v0.9.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, g, pub
}

func TestAGoodReleaseIsStagedAndVerifies(t *testing.T) {
	c, _, pub := setup(t, "v0.1.0", &release{tag: "v0.2.0", binary: []byte("the new program")})

	r, ok, err := c.Latest(t.Context())
	if err != nil || !ok || r.Version != "v0.2.0" {
		t.Fatalf("latest = %+v, %v, %v", r, ok, err)
	}

	dir := filepath.Join(t.TempDir(), "update")
	if err := c.Stage(t.Context(), r, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, asset)); string(b) != "the new program" {
		t.Errorf("staged %q", b)
	}

	// Checked again from the files alone, as a root helper does.
	if err := selfupdate.Verify(dir, asset, pub, namespace); err != nil {
		t.Errorf("verify the staged folder: %v", err)
	}

	// Changed after staging, it no longer verifies.
	os.WriteFile(filepath.Join(dir, asset), []byte("something else"), 0o600)
	if err := selfupdate.Verify(dir, asset, pub, namespace); !errors.Is(err, selfupdate.ErrUnverified) {
		t.Errorf("a changed binary = %v; want ErrUnverified", err)
	}
	// A symbolic link in its place is refused, not followed.
	os.Remove(filepath.Join(dir, asset))
	if runtime.GOOS != "windows" {
		os.Symlink("/bin/sh", filepath.Join(dir, asset))
		if err := selfupdate.Verify(dir, asset, pub, namespace); !errors.Is(err, selfupdate.ErrUnverified) {
			t.Errorf("a symlink = %v; want ErrUnverified", err)
		}
	}
	// Checked with another key, nothing verifies.
	other, _, _ := ed25519.GenerateKey(nil)
	if err := selfupdate.Verify(dir, asset, other, namespace); !errors.Is(err, selfupdate.ErrUnverified) {
		t.Errorf("another key = %v; want ErrUnverified", err)
	}
}

// Nothing to do is not an error: no newer release, a development build, a
// refused version.
func TestNothingToDo(t *testing.T) {
	for _, tc := range []struct{ current, tag string }{
		{"v0.2.0", "v0.2.0"},
		{"v0.3.0", "v0.2.0"},
		{"v0.0.0-dev", "v0.2.0"},
		{"v0.8.0", "v0.9.0"},
	} {
		c, g, _ := setup(t, tc.current, &release{tag: tc.tag, binary: []byte("x")})
		if r, ok, err := c.Latest(t.Context()); ok || err != nil {
			t.Errorf("%s with %s published = %+v, %v, %v; want nothing to do", tc.current, tc.tag, r, ok, err)
		}
		if tc.current == "v0.0.0-dev" && len(g.fetched) != 0 {
			t.Errorf("a development build asked GitHub: %v", g.fetched)
		}
	}
}

func TestReleasesThatAreRefused(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(nil)
	for name, tc := range map[string]struct {
		rel  *release
		want error
	}{
		"none published": {nil, selfupdate.ErrNoRelease},
		"a draft":        {&release{tag: "v0.2.0", draft: true}, selfupdate.ErrNoRelease},
		"a pre-release":  {&release{tag: "v0.2.0", prerelease: true}, selfupdate.ErrNoRelease},
		"unsigned":       {&release{tag: "v0.2.0", noSig: true}, selfupdate.ErrUnverified},
	} {
		c, _, _ := setup(t, "v0.1.0", tc.rel)
		if _, _, err := c.Latest(t.Context()); !errors.Is(err, tc.want) {
			t.Errorf("%s = %v; want %v", name, err, tc.want)
		}
	}

	for name, rel := range map[string]*release{
		"signed with another key": {tag: "v0.2.0", binary: []byte("x"), key: otherKey},
		"a signature for another message": {tag: "v0.2.0", binary: []byte("x"),
			sums: []byte(strings.Repeat("0", 64) + "  " + asset + "\n"), sig: []byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n")},
		"sums not listing the asset": {tag: "v0.2.0", binary: []byte("x"), sums: []byte(strings.Repeat("0", 64) + "  other\n")},
		"a binary that doesn't match": {tag: "v0.2.0", binary: []byte("x"),
			sums: []byte(strings.Repeat("ab", 32) + "  " + asset + "\n")},
	} {
		c, g, _ := setup(t, "v0.1.0", rel)
		r, ok, err := c.Latest(t.Context())
		if err != nil || !ok {
			t.Fatalf("%s: latest = %v, %v", name, ok, err)
		}
		dir := t.TempDir()
		if err := c.Stage(t.Context(), r, dir); !errors.Is(err, selfupdate.ErrUnverified) {
			t.Errorf("%s: stage = %v; want ErrUnverified", name, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: left %v behind", name, entries)
		}
		// A bad signature costs two small requests, not the binary.
		if name == "signed with another key" && g.fetched["/dl/"+asset] != 0 {
			t.Errorf("the binary was downloaded for a release that isn't genuine")
		}
	}
}

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		current, candidate string
		want               bool
	}{
		{"v0.1.0", "v0.1.1", true},
		{"v0.1.9", "v0.2.0", true},
		{"v1.0.0", "v0.9.9", false},
		{"v0.1.0", "v0.1.0", false},
		{"v0.0.0-dev", "v9.0.0", false},
		{"v0.1.0", "0.2.0", false},
		{"v0.1.0", "v0.2", false},
		{"v0.1.0", "v0.02.0", false},
		{"v0.1.0", "v0.+2.0", false},
	} {
		if got := selfupdate.Newer(tc.current, tc.candidate); got != tc.want {
			t.Errorf("Newer(%s, %s) = %v", tc.current, tc.candidate, got)
		}
	}
}

func TestTheRefusedList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "refused")
	if got := selfupdate.ReadRefused(path); len(got) != 0 {
		t.Errorf("a missing list = %v", got)
	}
	for i := range 12 {
		if err := selfupdate.Refuse(path, fmt.Sprintf("v0.%d.0", i)); err != nil {
			t.Fatal(err)
		}
	}
	selfupdate.Refuse(path, "v0.5.0")
	got := selfupdate.ReadRefused(path)
	if len(got) != 10 || got[len(got)-1] != "v0.5.0" || slices.Contains(got, "v0.1.0") {
		t.Errorf("refused = %v; want the last ten, v0.5.0 last", got)
	}
}

func TestNewNeedsAKey(t *testing.T) {
	if _, err := selfupdate.New(selfupdate.Config{Current: "v0.1.0", Repository: repo, Asset: asset, Namespace: namespace}); !errors.Is(err, selfupdate.ErrNoKey) {
		t.Errorf("no key = %v; want ErrNoKey", err)
	}
}
