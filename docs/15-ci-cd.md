# 15 — CI and CD

This is the standard for building, checking and shipping belfry and the
sentinel. The workflows, the Makefile and the scripts must meet it.
[11](11-install-update-and-releases.md) decides *what* happens when belfry
deploys and when a sentinel updates. This document is *how* the pipeline
makes it happen, and where each piece came from.

It is surveyed from the two sibling repositories whose shape belfry shares.
Each piece was learned the hard way there, and so were their own
predecessors:

- **[sum-app](https://github.com/jroedel/sum-app)**: push to deploy onto
  shared hosting with no root, which is belfry's half of
  [11](11-install-update-and-releases.md). It contributes CI, the deploy
  receiver behind a forced command, the three layers of superseding, the
  rollback, the secrets file, Dependabot with an automatic merge, and the
  Go version workflow. It took them from stewards, drop-in forms,
  mass-intentions and eumaeus.
- **[reconcile-checks](https://github.com/jroedel/reconcile-checks)**:
  signed releases of a Linux and Windows program that updates itself, which
  is the sentinel's half. It contributes the Windows CI job, the release
  built as a draft and published only after every gate passes, the gate
  that the binaries carry the real key, and the rule that nobody tags by
  hand. It took them from sion-backup.

## Principles

1. **A merge to `main` is a belfry deploy.** The pull request is the
   decision and the review; there is no second ceremony (`CLAUDE.md` §6).
2. **A sentinel release is deliberate.** Sentinels update themselves,
   unattended, at sites nobody visits often, so a release is a separate
   decision: a person runs the Release workflow. Nobody makes a tag by
   hand.
3. **What deploys is exactly what CI tested**: the same commit and the same
   binary, not a rebuild.
4. **A deploy that has been overtaken stops itself**, at the last moment
   when stopping costs nothing ([below](#superseding-a-deploy)).
5. **Nothing on the server changes until the new release has proven
   itself** against the live config and database, and a release that does
   not answer is rolled back by itself.
6. **A sentinel installs only what the release key signed**, and the key's
   private half is used by the release job alone.
7. **Runtime secrets never pass through GitHub.** A compromise of the
   pipeline stops at "can deploy code".
8. **One file holds every secret on the developer's machine**, and a copy
   of it in the password vault is enough to bring a new machine to a
   tested, deployable state.
9. **Every check that can silently pass is made to fail loudly in CI.** A
   check skipped because a tool is missing is a failure there, not a pass.
10. **A check that has nothing to check yet is grey, not green or red.**
    Steps that need Go code turn themselves on when the first command
    appears under `cmd/`. The deploy stays grey until `APP_HOST` is set.
11. **The pipeline is itself tested.** The receiver, the supersede check,
    the signing script and the version rule each have tests that run in
    CI.

## The pipeline

```
pull request ──► ci.yml ──► review ──► merge to main
                                            │
                     ci.yml on main (a newer push cancels an older run)
                                            │ success
                                            ▼
                     deploy.yml (workflow_run; queued, one at a time)
                       publish CI's binary as build-<sha12>
                       ─► stage: fetch, verify, belfry -check
                       ─► SUPERSEDED? ─yes─► discard, nothing changed
                                            │ no
                       activate: dump ─► stop ─► swap ─► start ─► /healthz
                       ─► (rollback on failure) ─► front end, cron
                       ─► public checks

a person: Actions → Release → Run workflow (patch | minor | major)
                                            │
                     release.yml (main only; the release environment)
                       checks ─► build four targets ─► SHA256SUMS, signed
                       ─► gates ─► draft ─► every file attached? ─► publish vX.Y.Z
                                            │
                     sentinels, within ~6 hours, while passive: verify, swap,
                     restart, roll back if belfry doesn't acknowledge (docs/11)
```

## CI: every pull request, and `main`

`ci.yml`, triggered by `pull_request` (never `pull_request_target`, which
would run a stranger's code with this repository's secrets), by pushes to
`main`, and by `workflow_dispatch` for `go-version.yml`.

**Rules for every workflow**, from sum-app:

- Actions are **pinned to a commit SHA**, with the version in a comment.
  Dependabot moves both.
- `permissions: contents: read` at the top, widened **per job** only where
  a job needs more.
- **`timeout-minutes` on every job.** A browser test with no time limit
  once hung a sibling's CI for 42 minutes.
- `concurrency: ci-${{ github.ref }}` with `cancel-in-progress: true`. A
  newer push to the same branch cancels the older run.
- The CI workflow's **name is load-bearing**, because the deploy follows it
  by name. A test checks that the two names agree.

**The checks**, each a separate step so that a red run names what failed,
spread over jobs that run side by side (from eumaeus): `test` (the unit
tests, with the Postgres service), `lint` (tidy, vet, gofmt, staticcheck),
`build` (every target, and the release binary the deploy ships), `scripts`
(shell tests, ShellCheck, actionlint, the secrets template) and `windows`.
A run takes as long as its slowest job, `build`: under three minutes with
no cache at all (its five cross-builds from scratch), where the same steps
one after another took four and a half to six.

- **`check` is a gate.** It is the job the ruleset on `main` requires, by
  name, along with `windows`. It runs after the four Linux jobs and passes
  only if all of them did. It runs even when one fails (`if: always()`),
  because GitHub counts a job skipped by its `if`, or by a failed job it
  needs, as passed.
- **A docs-only pull request runs no checks, and passes.** The first job,
  `changes`, compares the pull request's base and head with `git diff`. If
  every changed file ends in `.md`, `test`, `lint`, `build`, `scripts` and
  `windows` are skipped, which counts as passed, and `check` passes. It
  accepts a skipped job only when `changes` itself succeeded and found no
  code. A push to `main` and a dispatch always count as code. The workflow
  has no path filter: a workflow that a filter keeps from starting reports
  no checks at all, and the required ones then wait for good, so the pull
  request can never merge. That is a different thing from a skipped job,
  and it stuck #89 (#90). `scripts/workflow-names-test.sh` fails if a path
  filter comes back.
- **The Go caches move.** Each job restores the newest module and build
  cache saved by a push to `main`, and a push to `main` saves a new one,
  keyed on the commit. Pull requests read them and save none. setup-go's
  own cache, keyed on `go.sum` alone, was written once and never again, so
  every run rebuilt what had changed since that day.


| Check | Make target | Why |
|---|---|---|
| `go.mod` tidy | `make tidy-check` | |
| `go vet` for Linux and Windows, gofmt | `make lint` | The Windows packages sit behind build tags a Linux vet never opens |
| staticcheck, pinned | `make staticcheck` | [11](11-install-update-and-releases.md) |
| Unit tests with the race detector | `make test-unit` | No network, no radios: the sentinel's fixture mode stands in. Store tests reach a real Postgres 15, the host's major version (a service container in CI, `make db-up` locally), each in a schema of its own; in CI a database that doesn't answer is a failure, not a skip |
| Every target system builds | `make cross` | linux/amd64, linux/arm64, windows/amd64, windows/arm64 |
| Shell tests | `make shell-test` | Runs every `scripts/*-test.sh`, so a new test needs no registration: the receiver end to end, the supersede check, the release key, the version rule, the workflows' names |
| Scripts | `make check-scripts` | Each script parsed by its own shell, then pinned ShellCheck |
| Workflows | `make check-workflows` | Pinned actionlint |
| Secrets template | `make secrets-template-check` | `secrets.env.example` and the lists in `scripts/secrets` agree |
| belfry's release build is static | `make release` | The server has no Go and gets one file; a binary linked against the runner's glibc dies on the host |
| The sentinel on Windows | (the `windows` job) | vet, tests, and `sentinel version` on a real Windows runner, from reconcile-checks |
| Scrub for real data | to come | [12](12-threat-model-and-privacy.md): addresses outside the documentation ranges, and a list of forbidden words kept outside the repository. Neither sibling has one; it is belfry's own |

**Vulnerabilities: `vuln.yml`**, from sum-app. govulncheck runs **daily**
and on changes, in its own workflow, and does not gate deploys. In a
sibling, gating on it once blocked the very Go release that fixed the
advisory. reconcile-checks runs it inside CI; sum-app's reasoning wins
here, because belfry deploys from every merge.

## Dependencies and Go itself

**`.github/dependabot.yml`**: `gomod` and `github-actions`, weekly on
Monday, **grouped** into one pull request per ecosystem, so that a week's
bumps can't conflict with each other on `go.mod`. There is no npm.

**`go-version.yml`**: Dependabot doesn't bump the `go` line in `go.mod`,
and a Go patch release is where the standard library's security fixes
arrive. Daily at 05:00 UTC, this workflow opens a `go-x.y.z` pull request
for a new patch release and dispatches CI on it. If that pull request
falls into conflict, the workflow closes it and opens it again, and it
closes older `go-x.y.z` pull requests as superseded. A new **minor**
release opens an issue for a person instead, because it changes the
language.

**`dependabot-merge.yml`**: daily at 05:30 UTC, merges Dependabot's and
`go-version.yml`'s pull requests once they are **a day old, mergeable, and
every check green**, then dispatches the deploy and waits for it. A merge
made with the workflow's token can't trigger a deploy by itself. A failed
deploy makes this run red, which is the one email worth getting. This is
the one exception to "people merge" (`CLAUDE.md` §6). It comes from
sum-app; reconcile-checks has a person merge its bumps, because every merge
there is a release. Here a merged bump deploys belfry, which has a rollback,
and **releases no sentinel**: that still waits for a person. From the
siblings:

- its own concurrency group, **never `deploy-production`**. In eumaeus, the
  merge run waited on a deploy that was queued behind it, until GitHub's
  six-hour limit cancelled both;
- the green verdict **leaves out the vulnerability scan**, so a bump that
  fixes an advisory is not blocked by that advisory;
- `gh run watch` is **retried**, then the conclusion read directly. A
  GitHub error once reported a successful deploy as failed.

Once, by hand: Settings → Actions → General → "Allow GitHub Actions to
create and approve pull requests". Without it, the pull request is refused.

## CD: belfry, push to deploy

`deploy.yml` runs on **`workflow_run`: CI completed on `main` with
success**, and checks out `workflow_run.head_sha`, the commit CI tested. It
downloads CI's binary rather than building one. It can also be started by
hand (`workflow_dispatch`); a hand-started deploy runs the full checks
first, because it may name a commit CI never saw. It runs in the
**`production` environment** and stays grey until `APP_HOST` is set. Its
first step names every missing secret and variable at once.

The deploy key is restricted to one receiver on the server
(`deploy/receive.sh`), which fetches builds rather than accepting them
([below](#the-shared-hosting-account)). So the work is split: the
workflow's side is `scripts/deploy-ci`, and the server's side is the
receiver's `stage` and `activate`. `deploy/README.md` is the operator's view
of the same steps, and [11](11-install-update-and-releases.md) is what they
must achieve.

1. **Publish.** `deploy.yml` publishes CI's binary as the prerelease
   `build-<sha12>`, with the kit (`run.sh`, `supervise.sh`,
   `htaccess.template`) and `SHA256SUMS`. The newest ten are kept. A
   prerelease is never GitHub's "latest", so a sentinel never sees one.
2. **`stage`** (the receiver): download the release, check its sums, refuse
   a kit holding any other file, then the **pre-flight**: the *new* binary
   runs `-check` against the *live* `config.toml` and the live database.
   Its output must name the port Apache proxies to, the public address, and
   the very commit asked for. The binary stamps its own commit, so a release
   whose binary isn't the commit it is filed under fails here.
3. **Superseded?** [Below](#superseding-a-deploy). If so, `discard`.
4. **`activate`** (the receiver):
   1. **Dump the database**, after the supersede check and not in `stage`
      as sum-app does, because belfry's Postgres can be large and a deploy
      that stands down should not pay for one. Named by UTC timestamp and
      rotated by that name. It arrives with the first migration.
   2. **Swap, under the supervisor's lock.** Without the lock, the cron
      watchdog can restart the *old* binary mid-deploy, and the health
      check then passes against old code.
   3. **Start, guarded,** so `set -e` can't skip the rollback. That once let
      four bad deploys in a row through in mass-intentions.
   4. **Loopback health check.** `/healthz` must answer `ok <this commit>`.
      If it doesn't, **roll back** to `.last-good`, keep the failed binary
      as `.failed`, and fail the run. Migrations only add, so the previous
      binary still runs on the newer schema.
   5. **Front end and schedule, on every deploy.** The `.htaccess` and the
      cron watchdog are reinstalled each time, not once. The crontab may be
      shared, so our lines are found by their marker, and the new crontab
      is refused if any other line would change.
5. **Public checks**, from the runner: `http://` redirects to `https://`;
   `/` is answered by belfry (its Content-Security-Policy header), not by
   Apache; `/healthz` names the commit; `config.toml`, `receive.conf`, the
   log and the backups are unreachable. A failed public check keeps the
   release and fails the run, because it can't tell a bad binary from a
   misconfigured Apache.

### Superseding a deploy

When a newer pull request is merged while a deploy is under way, the older
deploy stops itself at the last moment when stopping costs nothing. Three
merges in a minute ship once, not three times. There are three layers:

1. **CI on `main`** cancels its own older run when a newer push arrives.
2. **The deploy's concurrency group** (`deploy-production`,
   `cancel-in-progress: false`) runs one deploy at a time. GitHub replaces a
   pending run with a newer one, so at most one waits.
3. **The deploy checks for itself.** After `stage` and immediately before
   `activate`, `scripts/deploy-ci` compares its commit with the tip of
   `main` on GitHub. If `main` has moved on, it asks the receiver to
   `discard`, says so, and succeeds.

**Never `cancel-in-progress` on the deploy.** Cancelled between the stop
and the start, it would leave belfry down until the watchdog noticed. The
check **fails open**: if GitHub can't be reached, the deploy goes ahead,
because a deploy that silently does nothing is worse than one extra
release.

### The deploy is tested end to end

`scripts/receive-test.sh` runs the real receiver, `supervise.sh` and
`run.sh` against a throwaway home, with real processes on a loopback port
and a small fake belfry (`scripts/testdata/fakeapp`). It covers every
refusal; a release that is missing, tampered with, or not the commit it
claims; a first deploy, then a deploy over a running belfry; a broken
release rolled back; a discard that leaves the live belfry alone; and
another project's cron lines surviving every deploy.
`scripts/deploy-supersede-test.sh` runs the real `superseded` function
against a real bare repository.

### The shared hosting account

belfry runs on shared hosting with no root
([11](11-install-update-and-releases.md)), so a plain deploy key would be a
shell on the account, next to anything else the account runs. The decision
is sum-app's: **a forced command.** The key's line in `authorized_keys` is
`restrict,command="…/receive.sh"`, so the key can run the receiver and
nothing else. **The receiver fetches rather than receives**: the key can
only name a commit, and the receiver downloads that commit's build from this
repository's releases. A stolen key can redeploy a build already published
from `main`, and nothing more. **The receiver changes only by hand**
(`make prod-install`), never by a deploy, because a deploy that could
replace the receiver could replace it with one that accepts anything.

## Sentinel releases

`release.yml`, adapted from reconcile-checks. A person runs it on `main`
(Actions → Release → Run workflow) and chooses which part of the version to
raise. reconcile-checks releases on every merge; belfry doesn't, because
sentinels update unattended ([11](11-install-update-and-releases.md)).

1. **Ready?** On `main`, `cmd/sentinel` exists, `allowed_signers` is
   committed, and the `release` environment has the key. Every missing
   piece is named at once.
2. **The version**: the latest published `vX.Y.Z` with the chosen part
   raised, or `v0.1.0` (`scripts/release-version`). A commit already
   released is refused. A GitHub outage is never mistaken for "no release
   yet".
3. **The checks again** on the commit being released.
4. **Build** the four targets with the version and the release key's
   public half stamped in (`make release-all`), then `SHA256SUMS`, signed
   in the SSH signature format (`scripts/releasekey sign`), and verified
   against `allowed_signers` with the very command
   [11](11-install-update-and-releases.md) gives a person.
5. **Gate: the binaries carry the real key.** `sentinel version` must print
   the version and the key's fingerprint, and the other three binaries
   must contain the key. A build with no key, or the tests' key, would
   install and never update again.
6. **Draft**, invisible to every sentinel. A stale draft from an earlier
   run is deleted; an already published version is refused.
7. **Gate: every file built is attached** to the draft.
8. **Publish**, which makes the tag.

**Gate: self-update against a fake GitHub** (from reconcile-checks): the
tests of `foundation/sshsig`, `foundation/selfupdate`, `app/sentinel/service`
and `app/sentinel`, run again as a named step. A fake GitHub signs releases
with a throwaway key; the service stages and verifies one, the root helper
checks it again from its own copy, refuses a downgrade, another key, another
architecture or a symlink, installs a good one, and rolls it back when it
never reports.

Gate still to come: the previous published release updating itself to the
candidate. It needs systemd, so a machine rather than a runner.

### The release signing key

An Ed25519 key in OpenSSH format. reconcile-checks signs raw Ed25519 from a
Go program; belfry uses the SSH signature format instead, as
[11](11-install-update-and-releases.md) decides, so a fresh box can verify
a download with the `ssh-keygen` it already has. **A person makes it,
never an agent**, when the first sentinel release is near:

```sh
make release-keygen        # private half into secrets.env, public into allowed_signers
make release-send-secret   # the private half to the release environment's secret
# commit allowed_signers by pull request, then:
make release-status        # secrets.env, allowed_signers on main, the secret, main only: one verdict
```

**Then limit the `release` environment to `main`**, in GitHub: Settings >
Environments > release > Deployment branches and tags > Selected branches
and tags > add `main`, and nothing else. Until then, a workflow pushed on
any branch of this repository (not a fork's) can ask for the environment
and sign with the key. A branch guard in `release.yml` can't do this job,
because a run on another branch uses that branch's copy of the file.
`make release-status` fails, and says where to click, until the rule is
there. Required reviewers on the environment (whoever releases) make each
release wait for a click, which suits "a release is a person's decision".

Then update the vault note.

## Secrets

`secrets.env` in the repository root, gitignored, mode 600, documented key
by key in the tracked `secrets.env.example`. `scripts/secrets` sends each
key where its list says; a key on no list goes nowhere, and `check` says
so. A value is never printed, and the file is **parsed, never `source`d**.

| Group | Goes to | How |
|---|---|---|
| `DEPLOY_*` | GitHub secrets, `production` environment: the ssh host, user, port, the deploy key, the pinned host key | `make secrets-push` |
| `APP_*` | GitHub variables, repository level: hostname, port, directory, docroot. Nothing secret, and readable in a log | `make secrets-push` |
| `RELEASE_SIGNING_KEY_B64` | GitHub secret, `release` environment | `make release-send-secret` |
| everything else | `config.toml` on the server, over ssh from the person's machine: the database URL, mail relay, Tailscale credentials, OAuth signing key, Wi-Fi password key ([11](11-install-update-and-releases.md)) | `make secrets-install` |

Variables stay at **repository level**: a job-level `if: vars.X` can't see
environment variables, and eumaeus's deploy was skipped silently because of
it. `secrets-push` sends one secret per key, each value on standard input,
and reads the list back.

**The vault** holds the whole `secrets.env` as one note. Every value is a
single line (keys are base64), so a round trip through the vault can't
mangle it. `make secrets-check` prints the file's fingerprint, so the two
copies can be compared at a glance.

## What was not brought in

- **reconcile-checks' release on every merge**: sentinels update
  unattended, so a release is deliberate (principle 2).
- **reconcile-checks' govulncheck inside CI**: it would gate belfry's
  deploys on advisories published after the fact.
- **sum-app's browser and JavaScript tests**: they arrive with the console,
  if it has scripts.
- **sum-app's `upgrade-check`** (building the live commit and opening its
  database with the new one): planned there and not yet built. For belfry
  it belongs with the first migration, against a Postgres service in CI.

## Open questions

- Whether to move belfry to its own Unix user on the host, which would
  close the exposure a forced command leaves: the running belfry is the
  same user as anything else on the account.
- Whether to require a reviewer on the `production` environment by
  default, or only for a risky change.
- The scrub check: where the forbidden-words list lives (a repository
  secret, or a file on the developer's machine fed to a pre-commit hook), and
  whether it runs on issues and pull request text as well as files.
