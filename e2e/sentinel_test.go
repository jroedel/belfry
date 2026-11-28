// Package e2e_test runs belfry and a sentinel together. It is the one place
// both binaries' app packages meet, and it holds only tests, so neither
// binary links the other's code (CLAUDE.md section 5).
package e2e_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jroedel/belfry/app/belfry/ingestapp"
	"github.com/jroedel/belfry/app/sentinel"
	"github.com/jroedel/belfry/app/sentinel/fixture"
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

// A sentinel in fixture mode enrols with a code from belfry, replays
// testdata/fixtures/a-hall.jsonl, and every item lands in belfry's tables.
func TestAFixtureSentinelReportsToBelfry(t *testing.T) {
	ctx := t.Context()
	now := time.Now()

	pool := dbtest.Pool(t)
	log := slog.New(slog.DiscardHandler)
	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), "https://belfry.example.org")
	sentinels := sentinelbus.New(log, sentineldb.New(pool), audit, pgdb.Transactor(pool), sites.SiteProbes)
	if err := sentinels.KeepPartitions(ctx, now); err != nil {
		t.Fatal(err)
	}

	// An owner, a site, and a code, as the console makes them.
	req, err := users.BootstrapRequest(ctx, now, "s", "s", "owner@example.org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _, err := users.SignInWithCode(ctx, now, "owner@example.org", req.Code, "")
	if err != nil {
		t.Fatal(err)
	}
	users.ClaimBootstrap(ctx, now, "s", "s", owner)
	access, _ := sites.Access(ctx, owner.ID)
	site, err := sites.CreateSite(ctx, now, owner, access, sitebus.NewSite{Name: "Site A"})
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := sentinels.NewEnrolmentCode(ctx, now, owner, access, site.ID, "a-hall", sentinelbus.ProfilePi5)
	if err != nil {
		t.Fatal(err)
	}

	// belfry's protocol routes, on a real listener at a loopback address.
	mux := http.NewServeMux()
	ingestapp.Routes(mux, ingestapp.Config{Log: log, Sentinels: sentinels})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// The sentinel: enrol, then run the fixture once through, fast.
	state := t.TempDir()
	id, err := sentinel.Enrol(ctx, state, srv.URL, code, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := sentinel.LoadIdentity(state); err != nil || again.Sentinel != id.Sentinel {
		t.Fatalf("the saved identity = %+v, %v", again, err)
	}

	// The site's probe targets change after enrolment, so the sentinel
	// hears of them as a settings.update once it runs.
	own := sitebus.DefaultProbes("")
	own.NTP = []string{"time.example.org"}
	if err := sites.SetProbes(ctx, now, owner, access, site.ID, &own); err != nil {
		t.Fatal(err)
	}
	newSettings, err := sentinels.Settings(ctx, site.ID)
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
	defer box.Close()

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- (&sentinel.Runner{
			Log:           log,
			Client:        sentinel.NewClient(mustURL(t, srv.URL), id),
			Outbox:        box,
			Sources:       []sentinel.Source{src},
			Version:       "v0.0.0-test",
			ID:            id,
			Every:         100 * time.Millisecond,
			Dir:           state,
			CommandsEvery: 100 * time.Millisecond,
		}).Run(runCtx)
	}()

	want := map[string]int{"link": 2, "scan": 1, "observation": 3, "log_line": 1, "event": 2}
	deadline := time.Now().Add(15 * time.Second)
	for {
		got := map[string]int{}
		for table := range want {
			var n int
			pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n)
			got[table] = n
		}
		// belfry commits the rows before its answer reaches the sentinel, and
		// the sentinel empties its outbox only on that answer. Stopping the
		// runner as soon as the rows show can cancel it in between, which
		// leaves items it would only send again; so wait for both.
		left, _, _ := box.Len(ctx)
		// The sentinel saves new settings before it acknowledges them, so
		// belfry's record of the acknowledgement is the last to change.
		saved, _ := sentinel.LoadIdentity(state)
		var acked string
		pool.QueryRow(ctx, "SELECT settings_version FROM sentinel").Scan(&acked)
		if equal(got, want) && left == 0 && saved.Settings.Version == newSettings.Version && acked == newSettings.Version {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 15 s belfry has %v (want %v), %d items are still in the outbox, and the sentinel has settings %q (want %q)",
				got, want, left, saved.Settings.Version, newSettings.Version)
		}
		time.Sleep(50 * time.Millisecond)
	}

	stop()
	if err := <-done; err != nil {
		t.Errorf("the runner: %v", err)
	}

	// belfry has seen the sentinel with its version.
	list, _ := sentinels.Sentinels(ctx, access, site.ID)
	if len(list) != 1 || list[0].Version != "v0.0.0-test" || list[0].LastSeq != 9 || list[0].SettingsVersion != newSettings.Version {
		t.Errorf("belfry's record of the sentinel = %+v", list)
	}
}

func equal(a, b map[string]int) bool {
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}
