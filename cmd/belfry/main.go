// Command belfry is the hub: the console, the JSON API, MCP, and the
// endpoint sentinels report to (docs/02-architecture.md).
//
// It listens on a loopback port behind Apache on the hosting account
// (docs/11, "belfry: push to deploy"; docs/15-ci-cd.md). So far it serves a
// holding page and /healthz: the skeleton exists to prove the path from a
// merge to the server before any feature rides on it. Copied from sum-app.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/app/belfry/homeapp"
	"github.com/jroedel/belfry/app/sdk/health"
	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/stores/pg"
	"github.com/jroedel/belfry/foundation/build"
	"github.com/jroedel/belfry/foundation/logger"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "belfry:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath = flag.String("config", "config.toml", "path to the configuration file")
		check      = flag.Bool("check", false, "load and validate the configuration, print a summary, and exit")
	)

	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	migrator, err := pg.Migrator()
	if err != nil {
		return err
	}

	// -check exists for the deploy, which runs the *new* binary against the
	// *live* config and database while the old one is still serving. A
	// config or a database the new binary will not accept is then a deploy
	// that swaps nothing, rather than a process that dies after the rename
	// with the previous one gone.
	if *check {
		return runCheck(cfg, migrator)
	}

	logFile, shouldClose, err := openLog(cfg.Log.File)
	if err != nil {
		return err
	}
	if shouldClose {
		defer logFile.Close()
	}

	level, err := logger.Level(cfg.Log.Level)
	if err != nil {
		return fmt.Errorf("%s: %w", *configPath, err)
	}

	log := logger.New(logFile, level)
	log.Info("starting", "commit", build.Commit(), "public", cfg.Server.BaseURL)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := openAndMigrate(ctx, log, cfg, migrator)
	if err != nil {
		return err
	}
	defer pool.Close()

	ready := func(ctx context.Context) error { return migrator.Verify(ctx, pool) }

	return web.Serve(ctx, log, cfg.Server.ShutdownGrace.Duration, cfg.Server.Addr, routes(log, ready))
}

// openAndMigrate connects and applies pending migrations, under the advisory
// lock that keeps a deploy's start and the cron watchdog's from racing.
func openAndMigrate(ctx context.Context, log *slog.Logger, cfg config, migrator pgdb.Migrator) (*pgxpool.Pool, error) {
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	pool, err := pgdb.Open(openCtx, cfg.DB.URL, cfg.DB.MaxConns)
	if err != nil {
		return nil, err
	}

	status, err := migrator.Migrate(openCtx, pool)
	if err != nil {
		pool.Close()
		return nil, err
	}

	log.Info("migrations", "applied", status.Applied+len(status.Pending), "new", len(status.Pending), "newer_than_this_binary", len(status.Newer))

	return pool, nil
}

// runCheck prints the summary, then proves the database answers and that
// every pending migration applies, in a transaction it rolls back.
//
// The summary is printed first, so that a failure below still shows the
// lines the deploy reads. Nothing printed names the database: the deploy
// copies this output into a public GitHub Actions log.
func runCheck(cfg config, migrator pgdb.Migrator) error {
	fmt.Print(cfg.summary(build.Commit()))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := pgdb.Open(ctx, cfg.DB.URL, 1)
	if err != nil {
		return err
	}
	defer pool.Close()

	status, err := migrator.DryRun(ctx, pool)
	if err != nil {
		return err
	}

	fmt.Printf("migrations     %d applied, %d to apply, %d newer than this binary\n",
		status.Applied, len(status.Pending), len(status.Newer))

	return nil
}

// routes is every route the app answers, inside the middleware every request
// passes through. The order of the chain is the order it is read in: the
// request id first, so the request line and a panic line share it; logging
// outside panics, so a panic still gets its request line; headers before
// anything can write a body.
func routes(log *slog.Logger, ready func(context.Context) error) http.Handler {
	mux := http.NewServeMux()

	mux.Handle("GET /healthz", health.Handler(log, build.Commit(), ready))
	homeapp.Routes(mux)

	return web.Wrap(mux,
		web.RequestID(),
		web.Logging(log),
		web.Panics(log),
		web.SecureHeaders(page.Policy()),
	)
}
