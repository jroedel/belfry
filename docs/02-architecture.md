# 02 — Architecture

## The shape

```
            people (browser, phone)          Claude (MCP)
                     │  HTTPS                    │  HTTPS + OAuth
                     ▼                           ▼
  ┌───────────────────────────────────────────────────────────┐
  │ belfry (one Go binary)                                    │
  │   console · JSON API · MCP · ingest · alerts · audit      │
  │   embedded Tailscale node (tsnet)                         │
  └─────────────┬─────────────────────────────┬───────────────┘
                │ Postgres                    │ tailnet; HTTPS as fallback
                ▼                             ▼
          ┌──────────┐            ┌─────────────────────────┐
          │ Postgres │            │ sentinels at each site  │
          └──────────┘            │  sentinel (Go) + SQLite │
                                  │  tailnet node, LED      │
                                  └─────────────────────────┘
```

- **One repository, two binaries**: `cmd/belfry` and `cmd/sentinel`. They
  share the wire types, the version and release code, and the foundation
  packages. They are released together, and the protocol is versioned
  ([05](05-sentinel-protocol.md)).
- **belfry** is one static Go binary on shared hosting (no root, no
  systemd): a web server behind the host's Apache proxy, kept alive by a cron
  supervisor, and deployed by push ([11](11-install-update-and-releases.md)). It stores everything in
  **Postgres**.
- **The tailnet** connects belfry to its sentinels. belfry joins it in
  userspace through `tailscale.com/tsnet`, which needs no root and no
  daemon. Linux sentinels run the ordinary `tailscaled`, which also gives
  Tailscale SSH ([10](10-remote-access.md)); Windows sentinels embed their
  node, as belfry does ([13](13-windows-sentinels.md)). Sentinels never need
  an open port and never sit behind a port forward.
- **belfry's public face** (console, API, MCP, enrolment) is HTTPS on its
  own hostname. Its sentinel endpoint answers on the tailnet and, as a
  **fallback** for a sentinel that can't reach the tailnet, on the public
  hostname too, slower and with the same signed requests
  ([05](05-sentinel-protocol.md), "Reaching belfry").
- **A sentinel** is one static Go binary: a systemd service on a Raspberry
  Pi or any Linux box, or a Windows service on a PC. It keeps its outbox, its
  stance and its settings in **SQLite**, and its few secrets where only its
  own service can read them ([05](05-sentinel-protocol.md)).

## Why these choices

- **Go, static binaries, no CGO.** One file to deploy, cross-compiled for linux/amd64 (belfry, sentinels),
  linux/arm64 (Pi sentinels), and windows/amd64 and windows/arm64.
- **Postgres for belfry**, rather than SQLite, because
  belfry stores time series from many sentinels with partitioned retention
  (monthly partitions dropped whole, see
  [06](06-sites-and-declared-state.md)), and does JSON queries on events
  for MCP. The hosting account offers Postgres.
- **SQLite on the sentinel**, because it is a single process on one disk
  that must keep working when belfry is unreachable.
- **Tailscale** because it is how admins reach a sentinel to troubleshoot
  (SSH, a browser on the sentinel's network, a test from their own laptop),
  and it solves the sentinel's NAT problem for free. Its identity also
  doubles as the sentinel's network identity ([05](05-sentinel-protocol.md)).

## The data model

```
site ────────────┬── membership (person, role: admin | viewer)
                 ├── declared state (versions)            → 06
                 ├── network password (encrypted)         → 05
                 ├── sentinel ──┬── interface ──┬── link (attachment over time)
                 │              │               └── vlan (on a trunk)
                 │              ├── stance (history; one current, with expiry)
                 │              ├── observation (1-minute summaries)
                 │              ├── event (discrete; typed)
                 │              ├── log line (filtered, from its own logs)
                 │              ├── scan (access points heard)
                 │              └── test run (join loop, walkabout, segmentation, load)
                 ├── place (walkabout tags)
                 ├── proposal ── approval
                 └── alert rule, alert, subscription
audit entry (every change, belfry-wide)
```

People reach a site through memberships; owners reach every site
([03](03-sign-in-roles-and-audit.md)). An owner's membership is one row
that names no site, and a site admin's or viewer's names its site.

Around these sit the records that run belfry rather than describe sites:

| Record | Holds | Doc |
|---|---|---|
| person, session, passkey, backup code | who can sign in, and how | [03](03-sign-in-roles-and-audit.md) |
| MCP key | a connection's key, bound to a person, revocable | [03](03-sign-in-roles-and-audit.md) |
| security log | sign-ins, sign-outs, failures (1 year) | [03](03-sign-in-roles-and-audit.md) |
| enrolment code | one-time code, site, name, profile, expiry, used or not | [05](05-sentinel-protocol.md) |
| sentinel key | its Ed25519 and X25519 public keys, revoked or not | [05](05-sentinel-protocol.md) |
| command | queued for a sentinel, with its acknowledgement | [05](05-sentinel-protocol.md) |
| SSH grant | person, sentinel, start, end, reason, closed by whom | [10](10-remote-access.md) |
| version hold | a sentinel version held back at a site, and why | [11](11-install-update-and-releases.md) |
| alert, subscription, quiet hours | an alert's episode and state; who gets which site's mail, and when | [07](07-events-and-alerts.md) |

- **Site**: a network its admins control. It has a time zone (for display;
  everything is stored in UTC) and the declared state.
- **Sentinel**: belongs to exactly one site. It has a name (`a-hall`), a
  hardware profile, its Tailscale node identity and its signing key
  ([05](05-sentinel-protocol.md)). It also has **identity hints**: its MAC
  addresses and current addresses, which Claude uses to find it in a
  controller's client list.
- **Interface**: a radio or a port on the sentinel: `wlan0`, `wlan1`
  (the monitor-capable adapter), `eth0`. A wired interface on a trunk port
  has **VLAN** subinterfaces, brought up only in stances that use them.
- **Link**: what an interface is attached to, over time. For Wi-Fi: network
  name, BSSID, band, channel, width, security, fast-roaming and PMF
  negotiated. For wired: speed, duplex, VLAN. For both: address, gateway,
  DHCP server, DNS servers. A new row is written whenever any of these
  changes, so the link history is a list of changes, not samples.
- **Observation**: a one-minute summary per sentinel, interface and metric
  (count, minimum, maximum, mean, last), and for latency metrics a
  histogram over fixed buckets, so that hourly and daily rollups can give
  true percentiles. Metrics are named and typed in code
  (`wifi.rssi_dbm`, `probe.dot.ms`, `wired.speed_mbps`,
  `clock.offset_ms`). The sentinel summarises before sending; raw samples
  stay on the sentinel unless a test asks for them. The stance that produced
  each summary is recorded with it.
- **Event**: anything discrete: a join attempt and its phases, a disconnect
  with its reason code, a DHCP change, a BPDU seen, a probe that started or
  stopped failing, a stance change, drift. Typed, with a JSON body.
  [07](07-events-and-alerts.md) lists them.
- **Log line**: a line from the sentinel's own logs (kernel, Wi-Fi driver,
  `wpa_supplicant`, DHCP client), kept because a filter matched it.
  [04](04-the-sentinel.md) says which.
- **Scan**: the access points heard in one scan: BSSID, network name,
  channel, width, signal, security and capabilities (fast roaming, PMF,
  Wi-Fi generation).
- **Test run**: one active test, with its parameters, its stance, its
  results and its samples, for example a walkabout's one-second samples tagged
  with places.
- **Place**: a name for a spot at a site (`kitchen`, `upstairs hall`), used
  to tag walkabout samples.
- **Proposal, approval**: [08](08-claude-and-mcp.md).
- **Audit entry**: who (person, or Claude on behalf of a person, or a
  sentinel, or belfry itself), what, which object, before and after, when.
  Written in the same transaction as the change ([03](03-sign-in-roles-and-audit.md)).

## Storage in Postgres

- **Version**: Postgres 15, the major version the hosting account runs
  (`make prod-probe`, November 2026). CI and `make db-up` run the same
  major, so SQL that only a newer Postgres accepts fails a test instead of
  a deploy. Move all three together when the host moves. belfry's own
  database user there may create schemas, partitioned tables and their
  partitions, and take an advisory lock; the server allows 400
  connections in all, shared with the account's other projects, of which
  belfry's pool takes at most `max_conns` (4). Disk is not a constraint:
  hundreds of gigabytes free, no quota. `make prod-probe` checks all of
  this again whenever it is in doubt.
- **Driver**: `github.com/jackc/pgx/v5`, with its own connection pool sized for
  shared hosting (a handful of connections).
- **Migrations**: numbered SQL files embedded in the binary
  (`business/stores/pg/migrations/0001_start.sql`, …), applied at start in
  order, all pending ones in one transaction, recorded in
  `schema_migrations`, under a Postgres advisory lock so two starts can't
  race. The runner is hand-written (`foundation/pgdb`), to keep
  dependencies few. Migrations only add, so the previous binary still runs
  on a newer schema, which is what makes a rollback safe
  ([11](11-install-update-and-releases.md)). A destructive change takes two
  releases, and its second migration is marked **breaking** by the first
  line `-- migrate: breaking`.
  - `belfry -check` (the deploy's pre-flight) applies the pending
    migrations in a transaction and rolls it back, so it refuses a binary
    whose migrations would fail. It also refuses one that is older than a
    breaking migration already applied.
  - `/healthz` reads `schema_migrations` on every call. It answers 503 when
    a migration this binary needs is missing, or a breaking one it doesn't
    know is applied. It says why only in the log, because the answer is
    public.
  - Nothing `-check` prints names the database: its output goes into the
    deploy's GitHub Actions log, which is public.
- **Time series**: `observation`, `event`, `log_line`, `scan`, `link` and
  `test_sample` are partitioned by month. Retention drops whole partitions, and rollups are
  written to `observation_hourly` and `observation_daily`
  ([06](06-sites-and-declared-state.md), "Retention"). The partitions are
  named `<table>_YYYY_MM` and made by belfry itself, not by a migration: at
  start and every hour, for every month an item may be stamped with (35
  days back to a month ahead). A batch that meets a missing one makes it and
  tries again.
- **Volume, roughly**: a sentinel in its passive stance sends about 60 metric
  summaries a minute, about 86,000 rows a day. Ten sentinels for 90 days is
  under 80 million rows in monthly partitions: comfortable for Postgres, and
  the reason the sentinel summarises.

## The code's layout

Three layers: `app` handles HTTP and the sentinel's runner, `business`
holds the domain logic and its stores, and `foundation` holds small
packages that know nothing of belfry. Each layer imports only the ones
below it.


```
cmd/belfry/            main, flags, -check
cmd/sentinel/          main, subcommands: run, enrol, install, update, version
app/belfry/            HTTP: console, JSON API, MCP, sentinel ingest, enrolment
app/sentinel/          the sentinel's runner: checks, stances, outbox, LED
app/sdk/               shared HTTP helpers, errors, middleware
business/domain/       userbus, sitebus, sentinelbus, observationbus, eventbus,
                       declaredbus, proposalbus, alertbus, auditbus
business/stores/pg/    Postgres stores and migrations
business/stores/lite/  the sentinel's SQLite store
business/wire/         the protocol's types, shared by both binaries
foundation/            mail, oauth, otp, webauthn, tsnet, selfupdate, keyring,
                       wifi (one interface: link, scan, connect, events),
                       ieparse (access points' information elements),
                       seal (passwords at rest and sealed to a sentinel),
                       netprobe (probes, optionally bound to one interface),
                       Linux: nl80211, wpactl (wpa_supplicant's control
                       socket), dhcp4 (a lease for one interface), netconf
                       (an address and route on it), vlan, bpdu, led;
                       Windows: wlanapi, eventlog, winsvc, dpapi;
                       logger
deploy/                belfry's deploy scripts; deploy/sentinel/: install
                       scripts (shell, PowerShell), systemd unit
docs/
```

The sentinel's checks and stances are written once against
`foundation/wifi` and the other small interfaces; each operating system's
packages implement them, behind build tags, and a missing ability is
reported, never faked. The fixture mode ([11](11-install-update-and-releases.md))
is one more implementation.

## Open questions

- Can tsnet run reliably inside the shared host's process limits (2048
  processes, 1024 open files per process)? Outbound UDP to a STUN server
  goes unanswered, so tsnet will reach the tailnet through Tailscale's
  relays over HTTPS, which the probe found reachable: slower, still fine
  for this traffic. Test before milestone 2. The open-files limit also
  caps belfry's concurrent connections, sentinels' long polls included.

