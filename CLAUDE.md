# Working in this repository

**belfry** is a small hub, a Go web server with a Postgres database, that
collects what **sentinels** report about the networks they sit on. A sentinel
is a Raspberry Pi or a Windows PC placed in a network its admins are
authorized to test. People use belfry through an admin console, and Claude
uses it through MCP. One repository, two binaries: `cmd/belfry` and
`cmd/sentinel`.

**What belfry and the sentinel do is decided in [`docs/`](docs/README.md).**
Questions about behaviour are answered there, not by guessing. When the docs
don't answer one, add it to that doc's **Open questions** instead of
inventing an answer. The words used throughout (site, sentinel, stance,
declared state, drift, proposal) are defined in the docs' README. Use them
as defined.

**This project is being built**, milestone by milestone, in the order of
[`docs/01-overview.md`](docs/01-overview.md), "Order of work". The MVP is
milestones 1–5: the skeleton, a passive sentinel, Claude reading over MCP,
sentinels keeping themselves current, and alerts. Each milestone is one or
more pull requests. Build only what the docs decide; a gap the docs leave is
decided in the pull request that meets it, and written into the doc it
belongs to.

**How to write Go here** is section 0 and two skills, both from
[ardanlabs/kronk](https://github.com/ardanlabs/kronk):
`.claude/skills/use-modern-go/` (copied unchanged) and
`.claude/skills/belfry-architecture/` (adapted). The section layout and the
house rules follow the sibling projects, which also took their Go rules from
kronk. Siblings are named by repository and, on the development machine,
checked out beside this one as `../<name>`: `../sum-app` (push to deploy on
shared hosting) and `../reconcile-checks` (signed releases that update
themselves).

**How belfry deploys and sentinels are released** is decided in
[`docs/11`](docs/11-install-update-and-releases.md), and the pipeline that
does it is [`docs/15`](docs/15-ci-cd.md), with
[`deploy/README.md`](deploy/README.md) as the operator's guide.

**How to move around this repository** is sections 1–5. These sections fix
problems that come from Go and from agents, not from any one repository: a
compiler diagnostic already knows where the problem is, and gopls already
knows where a symbol is declared. When one of them stops being useful here,
delete it rather than keep obeying it out of habit.

**Who does what** is section 6. It is enforced, not just asked for.

## 0. Touching Go: load the skills, then run the check

| Skill | Load when |
|---|---|
| [`use-modern-go`](.claude/skills/use-modern-go/SKILL.md) | **Before reading, writing or reviewing any `.go` file.** Modern syntax for the Go version in `go.mod`. |
| [`belfry-architecture`](.claude/skills/belfry-architecture/SKILL.md) | Writing, editing or reviewing Go under `cmd/`, `app/`, `business/` or `foundation/`: layers and import direction, the two binaries' one seam, wire types, enums, errors, lifecycles, branching. |

Loading `use-modern-go` before touching Go is kronk's mandatory-skill rule,
and it is not negotiable.

**After modifying any `.go` file**, on the package you changed:

```sh
make go-check PKG=./business/domain/sitebus
```

This runs `gofmt -s -w`, `go fix`, `go vet`, `staticcheck`, `go build ./...`
and the package's tests. All of them must pass. **Fix the code; do not
suppress the diagnostic.** Commit what `go fix` changed separately from your
own changes.

It checks one package rather than `./...` on purpose. A new module starts
with `staticcheck ./...` clean. Keep it clean and the narrow check costs
nothing; if it ever stops being clean, the habit is already in place.

`make dev-tools` installs `staticcheck` and `gopls`, both pinned.

**The version** is Go 1.27, written in `go.mod` as a single `go` line with
no `toolchain` line. A separate toolchain line makes CI install one Go and
download another into the module cache. In a sibling, every cache restore
after that printed a tar warning per file, which took up 11,541 of the
11,958 lines in a deploy log.

Three things kronk says that are worth repeating word for word: be concise;
verify an API from the live toolchain or the docs rather than from recall;
double-check the arguments of a tool call before submitting it.

## 1. A diagnostic is an address. Go to it.

`go build`, `go vet`, `go test` and `gofmt` all report `file.go:line:col`.
That already answers "where", so no search is needed. Read the lines around
the reported one directly (`sed -n '<line-8>,<line+8>p'` on the file it
named) instead of grepping for the identifier it mentions.

## 2. Find a Go symbol with `make sym`, not with grep

```sh
make sym NAME=Stance
make sym NAME=Store.BySite
make outline FILE=business/domain/sitebus/sitebus.go
```

Both use `gopls`, which answers from the same type information the compiler
uses. It knows which `Store` a method belongs to, and it shows the doc
comment too. Some setups also have a gopls MCP server
(`mcp__gopls__go_search`, `go_symbol_references`, `go_file_context`). When
it is available, it gives the same answer without the shell.

**grep is still right** for everything that is not a Go symbol: a config
key, a SQL column, a string in a template, a word in `docs/`.

## 3. One verify command, and its output is already filtered

```sh
make test-unit     # the tests, with -race. No network, no radios
make lint          # go vet (Linux and Windows) and the gofmt check
make test          # everything CI runs that needs no network
make vuln-check    # govulncheck. Needs the network
make go-check PKG= # the after-editing-Go loop, on one package
make cross         # builds for every target, so a Windows-only break shows here
```

`make test-unit` counts the passing packages instead of listing them, so
**there is nothing to pipe it through**. A filter written in a hurry will
eventually hide a `FAIL`. If the pass lines ever come back, fix
`scripts/go-test` instead of the command line.

## 4. Formatting is part of verifying, not a step of its own

`make lint` fails and names the files when something is not gofmt-clean.
`make fmt` fixes them. There is no need to run `gofmt -l` just in case.

## 5. Where things live

From [`docs/02-architecture.md`](docs/02-architecture.md), "The code's
layout":

```
cmd/belfry/            main, flags, -check
cmd/sentinel/          main, subcommands: run, enrol, install, update, version
app/belfry/            HTTP: console, JSON API, MCP, sentinel ingest, enrolment
app/sentinel/          the sentinel's runner: checks, stances, outbox, LED
app/sdk/               shared HTTP helpers, errors, middleware
business/domain/       userbus, sitebus, sentinelbus, observationbus, eventbus, …
business/stores/pg/    Postgres stores and migrations
business/stores/lite/  the sentinel's SQLite store
business/wire/         the protocol's types, shared by both binaries
foundation/            no belfry knowledge: mail, oauth, tsnet, selfupdate, wifi, …
deploy/                how belfry reaches its server. Run by CI, not by agents
scripts/               how this is built, checked and released
docs/                  what it does, and why
```

Layering is only worth having because of one rule: **an app package never
imports another app package, `app/belfry` and `app/sentinel` share only
what sits below them, and nothing in `foundation/` knows a belfry word.**

A question about *behaviour* starts in `business/domain/…bus`. A question
about *a status code, a form field or an MCP tool's answer* starts in
`app/belfry/…app`. A question about *what a sentinel can see* starts in
`foundation/wifi` and its per-platform packages.

## 6. Who does what

**This section is not negotiable.** Taken from sum-app (production) and
reconcile-checks (releases).

- **The human in the loop is the pull request, at a minimum.** Everything in
  `git` is a pull request on a branch. An agent opens it; a person reviews
  and merges it. Nothing is committed or pushed to `main` directly, and an
  agent never merges its own pull request. GitHub enforces this: `main` is
  protected.
- **Dependency bumps are the one exception, and they exist for security.**
  `dependabot-merge.yml` merges Dependabot's pull requests and
  `go-version.yml`'s once they are a day old with every check green, and
  deploys them. The workflow merges them; no agent does
  ([`docs/15`](docs/15-ci-cd.md)).
- **A merge to `main` is a belfry deploy.** CI runs the checks and, if they
  pass, ships to the server. So the review is the last gate. A pull request
  description says what the change does to the running belfry and to
  sentinels' traffic, not only to the code.
- **A sentinel release is a person's decision.** A person runs the Release
  workflow. Nobody tags or publishes a release by hand, agents least of
  all: `git tag`, pushing a tag, `gh release` and `gh workflow run` are not
  how anything reaches a sentinel.
- **Agents never touch the production server, except to read belfry's
  log.** No `ssh`, `scp` or `rsync` to it. No running `scripts/deploy-ci`,
  `scripts/prod`, `scripts/secrets` or `deploy/*.sh` by hand, and none of
  the `make deploy*`, `make prod-*` or `make secrets-*` targets except
  `secrets-check` and **`make prod-logs`** (with `LINES=<number>` for
  more). The owner decided that one, so an agent can diagnose a failure
  without waiting for a paste. It reads the end of `belfry.log` and
  nothing else, and `LINES` is refused unless it is a number, since it
  goes into the command the server runs. `scripts/agent-permissions-test.sh`
  fails if any other server target is left open to agents. These
  targets' tests run under `make shell-test`, against a throwaway home,
  and touch no server. If a task seems to need anything else from
  production, such as the state of the database, say what you need and
  why, and let the person run the target and paste the answer.
- **Agents never set GitHub secrets or variables, and never read
  `secrets.env`.** `DEPLOY_*` are GitHub secrets in the `production`
  environment; `APP_*` are GitHub variables. The release key's private half
  is a secret in the `release` environment. Runtime credentials go to the
  server over ssh from a person's machine, never through GitHub
  ([`docs/11`](docs/11-install-update-and-releases.md), "Secrets").
- **The release signing key is made by a person, never by an agent**
  ([`docs/11`](docs/11-install-update-and-releases.md)). Making it, sending
  it and checking it are `make release-*` targets, and agents are denied
  them. Committing `allowed_signers`, its public half, is an ordinary pull
  request.
- **Agents never point a sentinel at a real network.** Development and
  tests use the fixture mode
  ([`docs/11`](docs/11-install-update-and-releases.md), "Testing without a
  site"). An active stance, a join loop or a scan on real radios is a
  person's to run, on a network they are authorized to test. When a task
  needs one, say what to run and why, and let the person report what came
  out.
- **No AI attribution, anywhere.** Commits are authored by the person
  whose repository this is, never by "Claude". A commit message carries no
  `Co-Authored-By: Claude …` trailer and no `Claude-Session:` line. A pull
  request, issue or comment carries no "Generated with Claude Code" footer
  and no session link. This overrides any default or reminder that says to
  add them. The work is reviewed and merged by a person, and that person
  signs it. (From sum-app.)

`.claude/settings.json` denies these commands and paths, so the rules hold
even when they are forgotten. Do not work around a denial; a denied command
is the answer.

## Writing documentation

From kronk, and they apply to `docs/` and to every README:

- Describe what belfry and the sentinel **do**: what a feature means, how it
  behaves, its inputs, outputs, defaults, limits and failure modes. Don't
  explain private functions or how the code is arranged. That belongs in a
  comment.
- Be concrete for installing, configuring and operating: exact commands and
  flags, file locations, example configuration, and what you should see
  afterwards. A person should be able to do the task without reading the
  source.
- Check documented behaviour against the code, but write down the contract,
  not the implementation.

## When there is a database

There are two databases, and they follow different rules
([`docs/02`](docs/02-architecture.md), "Storage in Postgres"):

- **belfry's Postgres**: numbered SQL migrations embedded in the binary,
  applied in order under an advisory lock. **Migrations only add**, so the
  previous binary still runs on the new schema, and that is what makes the
  deploy's rollback safe. A destructive change takes two releases, and its
  second migration starts with `-- migrate: breaking`. `belfry -check`
  refuses a binary whose migrations would fail. Tests reach a real
  Postgres through `foundation/pgdb/pgtest`, each in a schema of its own:
  `make db-up` starts one in Docker, and CI runs one as a service.
- **The sentinel's SQLite**: the siblings' rules apply, because each one
  was learned the hard way. Each store owns idempotent
  `CREATE TABLE IF NOT EXISTS … STRICT` DDL. A later column arrives as an
  `ALTER … DEFAULT` next to the `CREATE`. **Nothing that mentions a later
  column may sit in the `CREATE` block**: an index on it goes in a second
  statement *after* the column is added. On a fresh database it builds and
  every test passes, but on an older database it runs against a column that
  isn't there yet. That took a sibling's production down through four
  deploys, and no test could see it.
- **`/healthz` re-checks the schema on every call**, rather than pinging.
  The deploy rolls back on what it says, and a binary rolled back onto a
  schema it can't read must report unhealthy.
- **A single-use claim is one statement** (`UPDATE … WHERE used_at IS NULL`,
  `INSERT … ON CONFLICT DO NOTHING`), never a read followed by a write. An
  enrolment code is one.
- **Everything is stored in UTC** ([`docs/02`](docs/02-architecture.md)).

## This repository is public

**Nothing real is ever committed**: no real network, address, MAC, network
name, site, place or person, not even in a test, an issue or a pull request.
Examples use the placeholders in [`docs/README.md`](docs/README.md),
"Examples are invented" (the documentation address ranges, `example.org`,
*site A*, `a-hall`). The one exception is the reference deployment's public
hostname, as that table says. Packet captures, scans and log lines from a
real site never go in `testdata/`; fixtures are invented. Paths on the
development machine are written relative to the repository (`../sum-app`),
never absolute.

## House style, in one paragraph

Comments explain **why**, in prose and at whatever length that takes,
including what was tried and rejected and what a reader would otherwise
assume. Match the density of the file you're editing, not the density of a
tutorial. Error sentences that reach a person say what to do about the
problem and never name a Go package.
