// Package selfupdate finds a newer release of a program on GitHub, fetches
// it, and checks it: the signed SHA256SUMS, the binary's hash, and what the
// binary says it is when run.
//
// Ported from ../reconcile-checks (foundation/selfupdate), which took it
// from sion-backup. What is kept: strict vX.Y.Z versions and a development
// build that never updates, drafts and pre-releases refused, downloads
// capped in size and time and hashed as they stream, and the refused list.
// What changed:
//
//   - The signature is the one `ssh-keygen -Y sign` makes (foundation/sshsig)
//     rather than a raw Ed25519 one, because that is what the release
//     workflow writes and what a person checks by hand with ssh-keygen.
//   - Fetching and checking are split. One process (an unprivileged
//     service) stages a release in a folder; another (a root helper) checks
//     the folder again with Verify before it installs anything, trusting
//     nothing the first one wrote. Installing, and putting the old version
//     back, are the caller's.
//   - Nothing here knows what it updates: the repository, the asset's name
//     and the signature's namespace come from the caller.
//
// This is a foundation leaf.
package selfupdate

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jroedel/belfry/foundation/sshsig"
)

// The two files that vouch for a release, beside its binaries: sha256sum's
// output over the binaries, and ssh-keygen's signature over its exact bytes.
const (
	SumsFile = "SHA256SUMS"
	SigFile  = "SHA256SUMS.sig"
)

// DefaultAPI is GitHub's API.
const DefaultAPI = "https://api.github.com"

// Limits. A release's metadata and its two small files are far under
// maxMetadata; a binary is far under maxBinary; a slow connection gets
// downloadTimeout, a hung one still ends.
const (
	maxMetadata     = 1 << 20
	MaxBinary       = 256 << 20
	apiTimeout      = 30 * time.Second
	downloadTimeout = 10 * time.Minute
	smokeTimeout    = 30 * time.Second
	maxRefused      = 10
	userAgent       = "selfupdate"
)

// Errors a caller can tell apart. Each wraps the particulars.
var (
	// ErrNoKey: built without a key to check releases with. Such a build
	// never updates; an unchecked release would be worse than none.
	ErrNoKey = errors.New("this build has no release key, so it doesn't update itself")
	// ErrNoRelease: nothing installable right now; the next check tries
	// again.
	ErrNoRelease = errors.New("there is no release this machine can install right now")
	// ErrUnverified: a release failed a check. Nothing was installed.
	ErrUnverified = errors.New("a release did not pass its checks, so it was not installed")
)

// Config is where releases come from and how they are checked.
type Config struct {
	// Current is this build's version.
	Current string

	// Key is the public half of the release key, and Namespace the
	// signature's namespace (ssh-keygen -n).
	Key       ed25519.PublicKey
	Namespace string

	// Repository is "owner/name"; API is GitHub's API, DefaultAPI when
	// empty.
	Repository string
	API        string

	// Asset is the name of the binary this machine runs, in a release.
	Asset string

	// Refused lists versions not to install again.
	Refused []string

	HTTP *http.Client
}

// Release is a newer release to install, found but not yet fetched.
type Release struct {
	Version string

	binary, sums, sig string
}

// Checker looks for releases and fetches them.
type Checker struct{ cfg Config }

// New checks cfg.
func New(cfg Config) (*Checker, error) {
	switch {
	case len(cfg.Key) == 0:
		return nil, ErrNoKey
	case len(cfg.Key) != ed25519.PublicKeySize:
		return nil, fmt.Errorf("the release key is %d bytes, not %d", len(cfg.Key), ed25519.PublicKeySize)
	case cfg.Repository == "" || cfg.Asset == "" || cfg.Namespace == "":
		return nil, errors.New("a repository, an asset and a namespace are all needed")
	}
	cfg.API = strings.TrimRight(cmp.Or(cfg.API, DefaultAPI), "/")
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: downloadTimeout}
	}
	return &Checker{cfg: cfg}, nil
}

type ghRelease struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// Latest finds the release to install. It reports false, with no error,
// when there is nothing to do: a development build, nothing newer, or a
// refused version.
func (c *Checker) Latest(ctx context.Context) (Release, bool, error) {
	if _, ok := parse(c.cfg.Current); !ok {
		return Release{}, false, nil
	}

	body, err := c.fetch(ctx, c.cfg.API+"/repos/"+c.cfg.Repository+"/releases/latest", "application/vnd.github+json", maxMetadata)
	if errors.Is(err, errNotFound) {
		return Release{}, false, fmt.Errorf("%w: %s has published no release yet", ErrNoRelease, c.cfg.Repository)
	}
	if err != nil {
		return Release{}, false, err
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return Release{}, false, fmt.Errorf("GitHub's answer about the latest release could not be read: %w", err)
	}

	// GitHub leaves drafts and pre-releases out of /latest already; checked
	// anyway, since one reaching every machine by mistake wouldn't announce
	// itself.
	switch {
	case rel.Draft:
		return Release{}, false, fmt.Errorf("%w: %s is still a draft", ErrNoRelease, rel.TagName)
	case rel.Prerelease:
		return Release{}, false, fmt.Errorf("%w: %s is a pre-release", ErrNoRelease, rel.TagName)
	case !Newer(c.cfg.Current, rel.TagName), slices.Contains(c.cfg.Refused, rel.TagName):
		return Release{}, false, nil
	}

	r := Release{Version: rel.TagName}
	for _, a := range rel.Assets {
		switch a.Name {
		case c.cfg.Asset:
			r.binary = a.URL
		case SumsFile:
			r.sums = a.URL
		case SigFile:
			r.sig = a.URL
		}
	}
	switch {
	case r.binary == "":
		return Release{}, false, fmt.Errorf("%w: %s has no %s", ErrNoRelease, rel.TagName, c.cfg.Asset)
	case r.sums == "" || r.sig == "":
		return Release{}, false, fmt.Errorf("%w: %s publishes no signed %s", ErrUnverified, rel.TagName, SumsFile)
	}
	return r, true, nil
}

// Stage fetches r into dir, as the asset's name, SumsFile and SigFile, and
// checks them with Verify. The signature is checked before the binary is
// fetched, so a release that isn't genuine costs two small requests. dir is
// emptied of those three names first; on any failure they are removed.
func (c *Checker) Stage(ctx context.Context, r Release, dir string) (err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	names := []string{c.cfg.Asset, SumsFile, SigFile}
	for _, n := range names {
		os.Remove(filepath.Join(dir, n))
	}
	defer func() {
		if err != nil {
			for _, n := range names {
				os.Remove(filepath.Join(dir, n))
			}
		}
	}()

	sums, err := c.fetch(ctx, r.sums, "application/octet-stream", maxMetadata)
	if err != nil {
		return fmt.Errorf("%w: %s's %s: %w", ErrUnverified, r.Version, SumsFile, err)
	}
	sig, err := c.fetch(ctx, r.sig, "application/octet-stream", maxMetadata)
	if err != nil {
		return fmt.Errorf("%w: %s's %s: %w", ErrUnverified, r.Version, SigFile, err)
	}
	want, err := signedSum(c.cfg.Key, c.cfg.Namespace, sums, sig, c.cfg.Asset)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnverified, r.Version, err)
	}
	if err := os.WriteFile(filepath.Join(dir, SumsFile), sums, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, SigFile), sig, 0o600); err != nil {
		return err
	}

	if err := c.download(ctx, r, filepath.Join(dir, c.cfg.Asset), want); err != nil {
		return err
	}
	return Verify(dir, c.cfg.Asset, c.cfg.Key, c.cfg.Namespace)
}

// Verify checks a staged release in dir from nothing but its files: the
// signature over SumsFile with key, then asset's hash against it. It reads
// regular files only, and none larger than a release has, so a folder
// someone else can write is safe to check.
func Verify(dir, asset string, key ed25519.PublicKey, namespace string) error {
	sums, err := readRegular(filepath.Join(dir, SumsFile), maxMetadata)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	sig, err := readRegular(filepath.Join(dir, SigFile), maxMetadata)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	want, err := signedSum(key, namespace, sums, sig, asset)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnverified, err)
	}

	got, err := hashRegular(filepath.Join(dir, asset))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	if got != want {
		return fmt.Errorf("%w: %s hashes to %s, and the signed %s says %s", ErrUnverified, asset, got, SumsFile, want)
	}
	return nil
}

// signedSum checks the signature over sums and only then reads asset's
// hash out of them.
func signedSum(key ed25519.PublicKey, namespace string, sums, sig []byte, asset string) (string, error) {
	if err := sshsig.Verify(key, namespace, sums, sig); err != nil {
		return "", fmt.Errorf("%s isn't signed with the release key: %w", SumsFile, err)
	}
	for line := range strings.Lines(string(sums)) {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != asset {
			continue
		}
		sum := strings.ToLower(fields[0])
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("%s has no proper hash for %s", SumsFile, asset)
		}
		return sum, nil
	}
	return "", fmt.Errorf("%s doesn't list %s", SumsFile, asset)
}

func (c *Checker) download(ctx context.Context, r Release, to, want string) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	resp, err := c.get(ctx, r.binary, "application/octet-stream")
	if err != nil {
		return fmt.Errorf("couldn't download %s; the next check tries again: %w", r.Version, err)
	}
	defer resp.Body.Close()

	f, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(resp.Body, MaxBinary+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return fmt.Errorf("couldn't download %s; the next check tries again: %w", r.Version, err)
	case n > MaxBinary:
		return fmt.Errorf("%w: %s's download is larger than any build", ErrUnverified, r.Version)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != want {
		return fmt.Errorf("%w: %s hashes to %s, and its signed %s says %s", ErrUnverified, r.Version, got, SumsFile, want)
	}
	return nil
}

var errNotFound = errors.New("not found")

func (c *Checker) get(ctx context.Context, url, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("%q is not an address: %w", url, err)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("couldn't reach GitHub: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%w: %s", errNotFound, url)
		}
		return nil, fmt.Errorf("GitHub answered %s to %s", resp.Status, url)
	}
	return resp, nil
}

func (c *Checker) fetch(ctx context.Context, url, accept string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()

	resp, err := c.get(ctx, url, accept)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("couldn't read GitHub's answer: %w", err)
	case int64(len(body)) > limit:
		return nil, fmt.Errorf("the answer from %s is far larger than it should be", url)
	}
	return body, nil
}

// Collect copies a staged release's files (asset, SumsFile and SigFile)
// from a folder someone else may write into to, which only the caller can,
// so that what is checked there can't change before it is installed. It
// copies regular files only, never following a symbolic link, none larger
// than a release has.
func Collect(from, to, asset string) error {
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	for name, limit := range map[string]int64{asset: MaxBinary, SumsFile: maxMetadata, SigFile: maxMetadata} {
		if err := copyRegular(filepath.Join(from, name), filepath.Join(to, name), limit); err != nil {
			return fmt.Errorf("%w: %w", ErrUnverified, err)
		}
	}
	return nil
}

func copyRegular(from, to string, limit int64) error {
	src, err := openRegular(from, limit)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, io.LimitReader(src, limit))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	return err
}

// readRegular reads a regular file of at most limit bytes, never following
// a symbolic link.
func readRegular(path string, limit int64) ([]byte, error) {
	f, err := openRegular(path, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func hashRegular(path string) (string, error) {
	f, err := openRegular(path, MaxBinary)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(f, MaxBinary)); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func openRegular(path string, limit int64) (*os.File, error) {
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	case info.Size() > limit:
		return nil, fmt.Errorf("%s is larger than it can be", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// The file named may have been swapped between the Lstat and the Open;
	// what was opened is what is checked.
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("%s changed while it was being opened", filepath.Base(path))
	}
	return f, nil
}

// Run runs the binary at path with args, and returns what it printed. It is
// the smoke test: after the hash and the signature, because running
// something that failed them is what this package exists not to do. A
// binary for the wrong architecture fails at once; one that hangs is cut off.
func Run(ctx context.Context, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s does not run: %w: %s", ErrUnverified, filepath.Base(path), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Newer reports whether candidate is a later version than current. Both
// must be strict vX.Y.Z; anything else is false in both directions, so a
// build somebody made by hand is never replaced, and a release this build
// can't reason about is never installed.
func Newer(current, candidate string) bool {
	c, ok := parse(current)
	if !ok {
		return false
	}
	n, ok := parse(candidate)
	if !ok {
		return false
	}
	for i := range 3 {
		switch {
		case n[i] > c[i]:
			return true
		case n[i] < c[i]:
			return false
		}
	}
	return false
}

// IsRelease reports whether v is a strict vX.Y.Z.
func IsRelease(v string) bool {
	_, ok := parse(v)
	return ok
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	rest, ok := strings.CutPrefix(v, "v")
	if !ok {
		return out, false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 9 || (len(p) > 1 && p[0] == '0') {
			return out, false
		}
		n := 0
		for _, r := range p {
			if r < '0' || r > '9' {
				return out, false
			}
			n = n*10 + int(r-'0')
		}
		out[i] = n
	}
	return out, true
}

// ReadRefused reads the refused list at path: one version a line. A
// missing file is an empty list.
func ReadRefused(path string) []string {
	b, err := readRegular(path, maxMetadata)
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.Lines(string(b)) {
		if v := strings.TrimSpace(line); IsRelease(v) {
			out = append(out, v)
		}
	}
	return out
}

// Refuse adds version to the refused list at path, keeping the last
// maxRefused, through a temporary file and a rename.
func Refuse(path, version string) error {
	list := slices.DeleteFunc(ReadRefused(path), func(v string) bool { return v == version })
	list = append(list, version)
	if len(list) > maxRefused {
		list = list[len(list)-maxRefused:]
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(strings.Join(list, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
