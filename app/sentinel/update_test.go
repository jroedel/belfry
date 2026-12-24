package sentinel

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/business/stores/lite/outbox"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/selfupdate"
	"github.com/jroedel/belfry/foundation/sshsig"
)

// fakeGitHub publishes tag, with a binary for this machine, signed with
// priv as the release workflow signs.
func fakeGitHub(t *testing.T, tag string, priv ed25519.PrivateKey) *httptest.Server {
	t.Helper()
	binary := []byte("sentinel " + tag)
	sum := sha256.Sum256(binary)
	sums := fmt.Appendf(nil, "%s  %s\n", hex.EncodeToString(sum[:]), service.Asset())
	digest := sha512.Sum512(sums)
	sig := sshsig.Armor(priv.Public().(ed25519.PublicKey), service.Namespace, "sha512",
		ed25519.Sign(priv, sshsig.SignedData(service.Namespace, "", "sha512", digest[:])))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host + "/dl/"
		switch r.URL.Path {
		case "/repos/" + service.Repository + "/releases/latest":
			b, _ := json.Marshal(map[string]any{"tag_name": tag, "assets": []map[string]string{
				{"name": service.Asset(), "browser_download_url": base + "bin"},
				{"name": selfupdate.SumsFile, "browser_download_url": base + "sums"},
				{"name": selfupdate.SigFile, "browser_download_url": base + "sig"},
			}})
			w.Write(b)
		case "/dl/bin":
			w.Write(binary)
		case "/dl/sums":
			w.Write(sums)
		case "/dl/sig":
			w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func updatingRunner(t *testing.T, current, published string) *Runner {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	srv := fakeGitHub(t, published, priv)
	c, err := selfupdate.New(selfupdate.Config{
		Current: current, Key: pub, Namespace: service.Namespace,
		Repository: service.Repository, API: srv.URL, Asset: service.Asset(), HTTP: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Runner{Log: slog.New(slog.DiscardHandler), Dir: t.TempDir(), Updates: &Updates{Checker: c}, updateNow: make(chan struct{}, 1)}
}

func TestANewerReleaseIsStagedAndTheHelperAsked(t *testing.T) {
	r := updatingRunner(t, "v0.1.0", "v0.2.0")
	r.checkUpdate(t.Context())

	if b, err := os.ReadFile(filepath.Join(r.Dir, "update", service.Asset())); err != nil || string(b) != "sentinel v0.2.0" {
		t.Errorf("staged %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, "requests", "update")); err != nil {
		t.Errorf("the helper wasn't asked: %v", err)
	}
}

func TestNothingNewerAsksNothing(t *testing.T) {
	r := updatingRunner(t, "v0.2.0", "v0.2.0")
	r.checkUpdate(t.Context())
	if _, err := os.Stat(filepath.Join(r.Dir, "requests", "update")); err == nil {
		t.Error("the helper was asked with nothing to install")
	}

	busy := updatingRunner(t, "v0.1.0", "v0.2.0")
	busy.Updates.Busy = func() bool { return true }
	busy.checkUpdate(t.Context())
	if _, err := os.Stat(filepath.Join(busy.Dir, "requests", "update")); err == nil {
		t.Error("a busy sentinel asked for an update")
	}
}

// The first update check of a run asks the helper to bring the units up to
// date, once, and not while an update is on probation or the sentinel is
// busy (service.RefreshUnits).
func TestTheFirstCheckAsksForTheUnitsOnce(t *testing.T) {
	asked := func(r *Runner) bool {
		t.Helper()
		_, err := os.Stat(filepath.Join(r.Dir, "requests", "refresh"))
		return err == nil
	}

	r := updatingRunner(t, "v0.2.0", "v0.2.0")
	probation := true
	r.Updates.OnProbation = func() bool { return probation }
	r.checkUpdate(t.Context())
	if asked(r) {
		t.Error("the units were asked for during a probation")
	}

	probation = false
	r.checkUpdate(t.Context())
	if !asked(r) {
		t.Fatal("the first check after the probation didn't ask for the units")
	}
	os.Remove(filepath.Join(r.Dir, "requests", "refresh"))
	r.checkUpdate(t.Context())
	if asked(r) {
		t.Error("the units were asked for twice in one run")
	}

	busy := updatingRunner(t, "v0.2.0", "v0.2.0")
	busy.Updates.Busy = func() bool { return true }
	busy.checkUpdate(t.Context())
	if asked(busy) {
		t.Error("a busy sentinel asked for the units, which may restart it")
	}
}

func TestUpdateCheckLooksNow(t *testing.T) {
	r := updatingRunner(t, "v0.1.0", "v0.2.0")
	if ack := r.askUpdateCheck(wire.Ack{ID: "u"}); !ack.Outcome.IsZero() && !ack.Outcome.Equal(wire.OutcomeDone) {
		t.Errorf("ack = %+v", ack)
	}
	select {
	case <-r.updateNow:
	default:
		t.Error("update.check didn't ask for a check")
	}

	none := &Runner{Version: "v0.0.0-dev"}
	if ack := none.askUpdateCheck(wire.Ack{ID: "u", Outcome: wire.OutcomeDone}); !ack.Outcome.Equal(wire.OutcomeRefused) {
		t.Errorf("a sentinel that doesn't update answered %+v; want refused", ack)
	}
}

func TestTheHealthyMarkerIsWrittenOnce(t *testing.T) {
	r := &Runner{Log: slog.New(slog.DiscardHandler), Dir: t.TempDir()}
	r.markHealthy()
	marker := filepath.Join(r.Dir, "update", "healthy")
	info, err := os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	os.Chtimes(marker, info.ModTime().Add(-time.Hour), info.ModTime().Add(-time.Hour))
	r.markHealthy()
	if again, _ := os.Stat(marker); !again.ModTime().Before(info.ModTime()) {
		t.Error("the marker was written twice in one run")
	}
}

// How the last update ended is told to belfry once, as an event.
func TestTheLastUpdateIsReportedOnce(t *testing.T) {
	box, err := outbox.Open(t.Context(), filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { box.Close() })

	at := time.Date(2026, 11, 28, 9, 3, 0, 0, time.UTC)
	r := &Runner{Log: slog.New(slog.DiscardHandler), Dir: t.TempDir(), Outbox: box, Updates: &Updates{
		Last: func() (service.Outcome, bool) {
			return service.Outcome{Result: "rolled_back", From: "v0.1.0", To: "v0.2.0", At: at}, true
		},
	}}
	r.reportUpdate(t.Context())
	r.reportUpdate(t.Context())

	items, err := box.Pending(t.Context(), 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Type != "sentinel.update_rolled_back" || !items[0].At.Equal(at) {
		t.Fatalf("queued %+v; want one sentinel.update_rolled_back", items)
	}
	var body map[string]string
	if json.Unmarshal(items[0].Body, &body) != nil || body["from"] != "v0.1.0" || body["to"] != "v0.2.0" {
		t.Errorf("body %s", items[0].Body)
	}
}

// A site holding its sentinels at an earlier version keeps a newer
// release from being staged; at or above it, it goes ahead.
func TestTheSitesHoldIsRespected(t *testing.T) {
	held := updatingRunner(t, "v0.1.0", "v0.2.0")
	held.ID.Settings.UpdateHold = "v0.1.5"
	held.checkUpdate(t.Context())
	if _, err := os.Stat(filepath.Join(held.Dir, "requests", "update")); err == nil {
		t.Error("a held sentinel asked for an update past its hold")
	}

	at := updatingRunner(t, "v0.1.0", "v0.2.0")
	at.ID.Settings.UpdateHold = "v0.2.0"
	at.checkUpdate(t.Context())
	if _, err := os.Stat(filepath.Join(at.Dir, "requests", "update")); err != nil {
		t.Errorf("a hold at the release's own version stopped it: %v", err)
	}
}
