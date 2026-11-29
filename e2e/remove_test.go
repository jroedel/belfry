package e2e_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jroedel/belfry/app/belfry/ingestapp"
	"github.com/jroedel/belfry/app/sentinel"
	"github.com/jroedel/belfry/app/sentinel/fixture"
	"github.com/jroedel/belfry/app/sentinel/service"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/lite/outbox"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/dbtest"
	"github.com/jroedel/belfry/business/stores/pg/sentineldb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/foundation/pgdb"
)

// Removing a sentinel from the console reaches the sentinel itself: an
// uninstall makes it ask its helper to remove it, a retirement to disable
// it, and either way it stops with Stopped, which the service turns into
// the exit status systemd doesn't restart.
func TestRemovingFromTheConsoleStopsTheSentinel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(w world, s sentinelbus.Sentinel) error
		want   service.Request
	}{
		{"uninstall", func(w world, s sentinelbus.Sentinel) error {
			return w.sentinels.RequestUninstall(t.Context(), time.Now(), w.owner, w.access, w.site.ID, s.ID)
		}, service.RequestUninstall},
		{"retire", func(w world, s sentinelbus.Sentinel) error {
			return w.sentinels.Retire(t.Context(), time.Now(), w.owner, w.access, w.site.ID, s.ID)
		}, service.RequestDisable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			state := t.TempDir()
			id, done := w.runSentinel(t, state)

			list, _ := w.sentinels.Sentinels(t.Context(), w.access, w.site.ID)
			if len(list) != 1 || list[0].ID.String() != id.Sentinel {
				t.Fatalf("sentinels = %+v", list)
			}
			if err := tc.remove(w, list[0]); err != nil {
				t.Fatal(err)
			}

			select {
			case err := <-done:
				st, ok := errors.AsType[sentinel.Stopped](err)
				if !ok || !st.Request.Equal(tc.want) {
					t.Fatalf("the runner ended with %v; want it stopped to %s", err, tc.want)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("the sentinel was still running 15 s later")
			}

			if _, err := os.Stat(filepath.Join(state, "requests", tc.want.String())); err != nil {
				t.Errorf("no request for the helper: %v", err)
			}
			s, err := w.sentinels.Sentinel(t.Context(), w.access, w.site.ID, list[0].ID)
			if err != nil || s.RetiredAt.IsZero() {
				t.Errorf("belfry's record afterwards = %+v, %v; want it retired", s, err)
			}
		})
	}
}

// world is belfry with an owner and a site, its protocol routes served on
// a loopback listener.
type world struct {
	sentinels *sentinelbus.Business
	owner     userbus.Person
	access    sitebus.Access
	site      sitebus.Site
	url       string
}

func newWorld(t *testing.T) world {
	t.Helper()
	ctx := t.Context()
	now := time.Now()

	pool := dbtest.Pool(t)
	log := slog.New(slog.DiscardHandler)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), "https://belfry.example.org")
	w := world{sentinels: sentinelbus.New(log, sentineldb.New(pool), audit, pgdb.Transactor(pool), sites.SiteProbes)}
	if err := w.sentinels.KeepPartitions(ctx, now); err != nil {
		t.Fatal(err)
	}

	req, err := users.BootstrapRequest(ctx, now, "s", "s", "owner@example.org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if w.owner, _, _, err = users.SignInWithCode(ctx, now, "owner@example.org", req.Code, ""); err != nil {
		t.Fatal(err)
	}
	users.ClaimBootstrap(ctx, now, "s", "s", w.owner)
	w.access, _ = sites.Access(ctx, w.owner.ID)
	if w.site, err = sites.CreateSite(ctx, now, w.owner, w.access, sitebus.NewSite{Name: "Site A"}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	ingestapp.Routes(mux, ingestapp.Config{Log: log, Sentinels: w.sentinels})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	w.url = srv.URL
	return w
}

// runSentinel enrols a-hall into state and runs it in fixture mode until
// the test ends; done has what Run returned.
func (w world) runSentinel(t *testing.T, state string) (sentinel.Identity, <-chan error) {
	t.Helper()
	ctx := t.Context()

	code, _, err := w.sentinels.NewEnrolmentCode(ctx, time.Now(), w.owner, w.access, w.site.ID, "a-hall", sentinelbus.ProfilePi5)
	if err != nil {
		t.Fatal(err)
	}
	id, err := sentinel.Enrol(ctx, state, w.url, code, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}

	src, err := fixture.Load(filepath.Join("..", "testdata", "fixtures", "a-hall.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	src.Once, src.Speed = true, 200

	box, err := outbox.Open(ctx, filepath.Join(state, "outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { box.Close() })

	done := make(chan error, 1)
	go func() {
		done <- (&sentinel.Runner{
			Log:           slog.New(slog.DiscardHandler),
			Client:        sentinel.NewClient(mustURL(t, w.url), id),
			Outbox:        box,
			Sources:       []sentinel.Source{src},
			Version:       "v0.0.0-test",
			ID:            id,
			Every:         100 * time.Millisecond,
			Dir:           state,
			CommandsEvery: 100 * time.Millisecond,
		}).Run(ctx)
	}()
	return id, done
}
