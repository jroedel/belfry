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
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jroedel/belfry/app/belfry/apiapp"
	"github.com/jroedel/belfry/app/belfry/authapp"
	"github.com/jroedel/belfry/app/belfry/consoleapp"
	"github.com/jroedel/belfry/app/belfry/ingestapp"
	"github.com/jroedel/belfry/app/sdk/health"
	"github.com/jroedel/belfry/app/sdk/mid"
	"github.com/jroedel/belfry/app/sdk/page"
	"github.com/jroedel/belfry/business/domain/alertbus"
	"github.com/jroedel/belfry/business/domain/auditbus"
	"github.com/jroedel/belfry/business/domain/declaredbus"
	"github.com/jroedel/belfry/business/domain/proposalbus"
	"github.com/jroedel/belfry/business/domain/sentinelbus"
	"github.com/jroedel/belfry/business/domain/sitebus"
	"github.com/jroedel/belfry/business/domain/userbus"
	"github.com/jroedel/belfry/business/stores/pg"
	"github.com/jroedel/belfry/business/stores/pg/alertdb"
	"github.com/jroedel/belfry/business/stores/pg/auditdb"
	"github.com/jroedel/belfry/business/stores/pg/declareddb"
	"github.com/jroedel/belfry/business/stores/pg/proposaldb"
	"github.com/jroedel/belfry/business/stores/pg/sentineldb"
	"github.com/jroedel/belfry/business/stores/pg/sitedb"
	"github.com/jroedel/belfry/business/stores/pg/userdb"
	"github.com/jroedel/belfry/business/wire"
	"github.com/jroedel/belfry/foundation/build"
	"github.com/jroedel/belfry/foundation/logger"
	"github.com/jroedel/belfry/foundation/mail"
	"github.com/jroedel/belfry/foundation/oauth"
	"github.com/jroedel/belfry/foundation/pgdb"
	"github.com/jroedel/belfry/foundation/seal"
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
	sites := sitebus.New(log, sitedb.New(pool), audit, users, pgdb.Transactor(pool), cfg.Server.BaseURL)
	if cfg.wifiKey != nil {
		k, err := seal.NewKeyring(cfg.WiFi.KeyID, cfg.wifiKey)
		if err != nil {
			return fmt.Errorf("the [wifi] key: %w", err)
		}
		sites.UseWiFiKey(k)
	}
	sentinels := sentinelbus.New(log, sentineldb.New(pool), audit, pgdb.Transactor(pool), sites.SiteProbes)
	alerts := alertbus.New(log, alertdb.New(pool), audit, pgdb.Transactor(pool), sender, cfg.Server.BaseURL)
	declared := declaredbus.New(log, declareddb.New(pool), audit, pgdb.Transactor(pool))
	connect(log, sites, sentinels, alerts, declared)
	proposals := proposalbus.New(log, proposaldb.New(pool), audit, pgdb.Transactor(pool), sentinels, sites, declared, alerts)
	proposals.UseMail(sender, cfg.Server.BaseURL, sites.Access)

	// The partitions sentinels' reports go in are made before serving, so
	// the first batch never waits on DDL, and then every hour, so a new
	// month's are there long before it starts.
	if err := sentinels.KeepPartitions(ctx, time.Now()); err != nil {
		return err
	}
	go keepPartitions(ctx, log, sentinels)
	go sweep(ctx, log, sentinels, declared, alerts, proposals)

	handler, err := routes(deps{
		log:       log,
		ready:     func(ctx context.Context) error { return migrator.Verify(ctx, pool) },
		users:     users,
		sites:     sites,
		sentinels: sentinels,
		alerts:    alerts,
		declared:  declared,
		proposals: proposals,
		audit:     audit,
		mail:      sender,
		baseURL:   cfg.Server.BaseURL,
		bootstrap: cfg.Bootstrap.Secret,
		stopping:  ctx.Done(),
	})
	if err != nil {
		return err
	}

	return web.Serve(ctx, log, cfg.Server.ShutdownGrace.Duration, cfg.Server.Addr, handler)
}

// keepPartitions runs KeepPartitions every hour until ctx ends. A failure is
// logged and tried again next hour; a batch that meets a missing partition
// makes it itself, so nothing is lost meanwhile.
func keepPartitions(ctx context.Context, log *slog.Logger, sentinels *sentinelbus.Business) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if err := sentinels.KeepPartitions(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("making next month's partitions", "err", err)
			}
		}
	}
}

// sweep raises sentinel.silent and sentinel.offline every minute until ctx
// ends, then checks each site for drift (docs/06), then opens and clears
// alerts on what that left, then mails what is due (docs/07). In that
// order, so an offline sentinel's alert, or a drift's, opens and is mailed
// in the same minute its event is raised. A failure is logged and tried
// again next minute.
func sweep(ctx context.Context, log *slog.Logger, sentinels *sentinelbus.Business, declared *declaredbus.Business, alerts *alertbus.Business, proposals *proposalbus.Business) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if _, err := sentinels.Sweep(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("saying which sentinels went quiet", "err", err)
			}
			if _, _, err := declared.Check(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("checking for drift", "err", err)
			}
			if _, _, err := alerts.Evaluate(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("opening and clearing alerts", "err", err)
			}
			if _, err := alerts.Notify(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("mailing alerts", "err", err)
			}
			if _, err := proposals.Expire(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("expiring proposals", "err", err)
			}
			if _, err := proposals.Notify(ctx, now); err != nil && ctx.Err() == nil {
				log.Error("mailing proposals", "err", err)
			}
		}
	}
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

// routes is every route the app answers: the console's, and the sentinel
// protocol's under /v1/, each inside its own chain.
//
// The order of a chain is the order it is read in: the request id first, so
// the request line and a panic line share it; logging outside panics, so a
// panic still gets its request line; headers before anything can write a
// body.
//
// Then the console's gates. SameOriginOnly refuses a write no page of this
// site made, before anything acts on it; MaxBody caps every body, since
// nothing belfry takes from a browser is large; Authenticate reads the
// session cookie and refuses nobody, so the sign-in pages live in the same
// chain as what they protect, and mid.Require on a route does the refusing.
//
// The protocol's chain has none of those: a sentinel has no session and no
// Origin, and a batch is larger than 64 KB. Each of its routes caps its own
// body, and the signature on it is the gate.
func routes(d deps) (http.Handler, error) {
	console := http.NewServeMux()

	pages, err := page.NewRenderer(d.log)
	if err != nil {
		return nil, err
	}

	console.Handle("GET /healthz", health.Handler(d.log, build.Commit(), d.ready))
	page.Static(console)

	err = consoleapp.Routes(console, consoleapp.Config{
		Log:       d.log,
		Users:     d.users,
		Sites:     d.sites,
		Sentinels: d.sentinels,
		Alerts:    d.alerts,
		Declared:  d.declared,
		Proposals: d.proposals,
		Audit:     d.audit,
		Mail:      d.mail,
		Pages:     pages,
		BaseURL:   d.baseURL,
	})
	if err != nil {
		return nil, err
	}

	err = authapp.Routes(console, authapp.Config{
		Log:             d.log,
		Users:           d.users,
		Mail:            d.mail,
		Pages:           pages,
		BootstrapSecret: d.bootstrap,
		BaseURL:         d.baseURL,
		Fetcher:         d.fetcher,
	})
	if err != nil {
		return nil, err
	}

	protocol := http.NewServeMux()
	ingestapp.Routes(protocol, ingestapp.Config{Log: d.log, Sentinels: d.sentinels, Stopping: d.stopping})

	// Claude's: the MCP server and the JSON API its tools are, behind an
	// MCP key rather than a session. No same-origin check: the callers are
	// MCP clients, not pages, and the key is the gate.
	claude := http.NewServeMux()
	err = apiapp.Routes(claude, apiapp.Config{
		Log:       d.log,
		Sites:     d.sites,
		Sentinels: d.sentinels,
		Alerts:    d.alerts,
		Declared:  d.declared,
		Proposals: d.proposals,
		Audit:     d.audit,
		BaseURL:   d.baseURL,
	})
	if err != nil {
		return nil, err
	}
	keyed := web.Wrap(claude,
		web.MaxBody(maxBody),
		mid.Bearer(d.log, d.users, time.Now, authapp.Challenge(d.baseURL)),
	)

	// The OAuth endpoints MCP clients call directly: the token endpoint
	// and the metadata. Not the console's chain: they are not pages, a
	// client's POST carries no same-origin proof, and no cookie is read.
	open := http.NewServeMux()
	authapp.OAuthRoutes(open, authapp.OAuthConfig{Log: d.log, Users: d.users, BaseURL: d.baseURL})
	openChain := web.Wrap(open, web.MaxBody(maxBody))

	mux := http.NewServeMux()
	mux.Handle(authapp.PathToken, openChain)
	mux.Handle("/.well-known/", openChain)
	mux.Handle("/mcp", keyed)
	mux.Handle("/api/", keyed)
	mux.Handle("/", web.Wrap(console,
		web.SameOriginOnly(d.baseURL),
		web.MaxBody(maxBody),
		mid.Authenticate(d.log, d.users, time.Now),
	))
	mux.Handle("/v1/", protocol)

	return web.Wrap(mux,
		web.RequestID(),
		web.Logging(d.log),
		web.Panics(d.log),
		web.SecureHeaders(page.Policy()),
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
	sentinels *sentinelbus.Business
	alerts    *alertbus.Business
	declared  *declaredbus.Business
	proposals *proposalbus.Business
	audit     *auditbus.Business
	mail      mail.Sender
	baseURL   string
	bootstrap string

	// stopping closes when belfry is told to stop, so that requests held
	// open are answered rather than cut.
	stopping <-chan struct{}

	// fetcher fetches OAuth clients' documents; the zero value, which
	// main uses, reaches public addresses only. Tests let it reach theirs.
	fetcher oauth.Fetcher
}

// connect ties the buses together: a change to a site's settings wakes its
// sentinels, the settings carry the site's update hold, a sentinel rolling
// an update back holds its site, an acknowledge link's person is checked
// against what they may do, and a newly approved declared state is checked
// for drift at once and its thresholds sent to the site's sentinels, and a
// segmentation run that sums up is judged against it, and the Port
// topology alert asks it whether BPDUs are expected. The tests' server is
// wired with it too.
func connect(log *slog.Logger, sites *sitebus.Business, sentinels *sentinelbus.Business, alerts *alertbus.Business, declared *declaredbus.Business) {
	alerts.UseAccess(sites.Access)
	alerts.UseDeclared(declared.ExpectsBPDUs)
	declared.OnApproved(func(siteID uuid.UUID) {
		if _, _, err := declared.CheckSite(context.Background(), time.Now(), siteID); err != nil {
			log.Error("checking a site for drift after an approval", "site", siteID.String(), "err", err)
		}
	})
	declared.OnApproved(sentinels.WakeSite)
	sentinels.UseThresholds(func(ctx context.Context, siteID uuid.UUID) (wire.Thresholds, error) {
		t, err := declared.SiteThresholds(ctx, siteID)
		return wire.Thresholds{WeakDBm: t.WeakDBm}, err
	})
	sites.OnProbesChanged(sentinels.WakeSite)
	sentinels.UseUpdateHold(sites.SiteHold)
	sentinels.UseConnect(sentinelbus.ConnectSources{
		Network: func(ctx context.Context, siteID uuid.UUID, ssid string) (sentinelbus.DeclaredNetwork, bool, error) {
			n, ok, err := declared.SiteNetwork(ctx, siteID, ssid)
			return sentinelbus.DeclaredNetwork{SSID: n.SSID, Security: n.Security, PMF: n.PMF, FT: n.FT, Bands: n.Bands}, ok, err
		},
		Seal:            sites.SealWiFiPassword,
		ClaudeMaySwitch: sites.SiteClaudeMaySwitch,
		VLANs:           declared.SegVLANs,
	})
	sentinels.OnSegmented(func(ctx context.Context, s sentinelbus.Segmented) {
		if _, _, err := declared.Segmented(ctx, time.Now(), s.SiteID, s.SentinelID, s.RunID, s.Iface, s.Results); err != nil {
			log.Error("judging a segmentation run", "run", s.RunID.String(), "err", err)
		}
	})
	sentinels.OnRolledBack(func(ctx context.Context, siteID uuid.UUID, sentinel, from, to string) {
		if err := sites.HoldAfterRollback(ctx, siteID, sentinel, from, to); err != nil {
			log.Error("holding a site's sentinels after a rollback", "site", siteID.String(), "err", err)
		}
	})
}
