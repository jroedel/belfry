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
	"github.com/jroedel/belfry/app/belfry/authapp"
	"github.com/jroedel/belfry/app/belfry/consoleapp"
	"github.com/jroedel/belfry/app/sdk/health"
	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/foundation/build"
	"github.com/jroedel/belfry/foundation/logger"
	"github.com/jroedel/belfry/foundation/mail"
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

	sender, err := mailer(cfg, log)
	if err != nil {
		return err
	}

	audit := auditbus.New(auditdb.New(pool))
	users := userbus.New(log, userdb.New(pool), audit, pgdb.Transactor(pool))

	handler, err := routes(deps{
		log:       log,
		ready:     func(ctx context.Context) error { return migrator.Verify(ctx, pool) },
		users:     users,
		sites:     sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool)),
		audit:     audit,
		mail:      sender,
		baseURL:   cfg.Server.BaseURL,
		bootstrap: cfg.Bootstrap.Secret,
	})
	if err != nil {
		return err
	}

	return web.Serve(ctx, log, cfg.Server.ShutdownGrace.Duration, cfg.Server.Addr, handler)
}

// mailer is the relay, or the log when none is configured (which loadConfig
// allows only on this machine).
func mailer(cfg config, log *slog.Logger) (mail.Sender, error) {
	if cfg.devMail() {
		log.Warn("no [mail] relay: sign-in codes are written to this log")
		return mail.LogSender{Log: log}, nil
	}

	return mail.NewSMTP(mail.Config{
		Host:     cfg.Mail.Host,
		Port:     cfg.Mail.Port,
		User:     cfg.Mail.User,
		Password: cfg.Mail.Password,
		From:     cfg.Mail.From,
		FromName: cfg.Mail.FromName,
	})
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
//
// Then the gates. SameOriginOnly refuses a write no page of this site made,
// before anything acts on it; MaxBody caps every body, since nothing belfry
// takes from a browser is large; Authenticate reads the session cookie and
// refuses nobody, so the sign-in pages live in the same chain as what they
// protect, and mid.Require on a route does the refusing.
func routes(d deps) (http.Handler, error) {
	mux := http.NewServeMux()

	pages, err := page.NewRenderer(d.log)
	if err != nil {
		return nil, err
	}

	mux.Handle("GET /healthz", health.Handler(d.log, build.Commit(), d.ready))
	page.Static(mux)

	err = consoleapp.Routes(mux, consoleapp.Config{
		Log:     d.log,
		Sites:   d.sites,
		Audit:   d.audit,
		Mail:    d.mail,
		Pages:   pages,
		BaseURL: d.baseURL,
	})
	if err != nil {
		return nil, err
	}

	err = authapp.Routes(mux, authapp.Config{
		Log:             d.log,
		Users:           d.users,
		Mail:            d.mail,
		Pages:           pages,
		BootstrapSecret: d.bootstrap,
	})
	if err != nil {
		return nil, err
	}

	return web.Wrap(mux,
		web.RequestID(),
		web.Logging(d.log),
		web.Panics(d.log),
		web.SecureHeaders(page.Policy()),
		web.SameOriginOnly(d.baseURL),
		web.MaxBody(maxBody),
		mid.Authenticate(d.log, d.users, time.Now),
	), nil
}

// maxBody is the largest request body belfry takes from a browser. The
// sentinel ingest has its own, larger cap.
const maxBody = 64 << 10

// deps is what the routes are built from.
type deps struct {
	log       *slog.Logger
	ready     func(context.Context) error
	users     *userbus.Business
	sites     *sitebus.Business
	audit     *auditbus.Business
	mail      mail.Sender
	baseURL   string
	bootstrap string
}
