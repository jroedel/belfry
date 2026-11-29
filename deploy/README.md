# Deploying belfry

How a merge reaches belfry's server, and the one-time setup a person does
before the first deploy. *What* a deploy must do is decided in
[`docs/11`](../docs/11-install-update-and-releases.md), "belfry: push to
deploy". *How* the pipeline does it, and where each piece came from, is
[`docs/15`](../docs/15-ci-cd.md). Copied from sum-app, which deploys the
same way to the same kind of host.

This directory is belfry's only. Sentinels are never deployed; they update
themselves from signed releases ([`docs/11`](../docs/11-install-update-and-releases.md),
"Sentinels update themselves"). Their install scripts will live in
`deploy/sentinel/`.

## How a deploy works

1. CI passes on `main` and keeps the static binary it built.
2. `deploy.yml` publishes that binary, with this directory's kit, as the
   prerelease `build-<first 12 of the commit>`.
3. `scripts/deploy-ci` asks the server's **receiver** (`receive.sh`) to
   `stage` the commit. The receiver downloads the release from GitHub,
   checks its sums, and runs the new binary's `-check` against the live
   `config.toml` and the live database. The live belfry is untouched.
4. If `main` has moved on in the meantime, the deploy says so, `discard`s,
   and stops. The newer commit's deploy follows.
5. Otherwise it asks the receiver to `activate`. The receiver dumps the
   database (once there is one), stops belfry, swaps in the new binary,
   starts it, and waits for `/healthz` to name the commit. If it doesn't,
   the receiver rolls back to the last good release. It then reinstalls the
   `.htaccess` and the cron watchdog.
6. The workflow checks the public site from outside.

**The deploy key can do nothing else.** On the server it is restricted to
`receive.sh`, which accepts only `stage`, `activate` or `discard` with a
commit, or `status`. The receiver fetches builds from GitHub Releases and
never accepts an uploaded file. A leaked key can therefore only redeploy a
build already published from `main`. That matters on a shared account,
where the same Unix user may run other projects.

## Files on the server

```
~/<APP_DIR>/               belfry's directory (700), outside public_html
  receive.sh, receive.conf the receiver and its settings: installed by make prod-install
  config.toml              the runtime config (600): installed by make secrets-install
  belfry                   the live binary, with .prev, .last-good and .failed beside it
  run.sh, supervise.sh     from the release kit, replaced on every deploy
  belfry.log, belfry.pid
  deployed-commit.txt
  backups/                 the pre-deploy and nightly dumps, once there is a database
~/<APP_DOCROOT>/.htaccess  the proxy, written by every deploy
crontab: two lines ending "# belfry" (@reboot start, and a 5-minute watchdog)
```

The account, its paths and its port are the deployment's, not the
repository's: they live in `secrets.env` and in GitHub's variables, never
in a tracked file ([`docs/11`](../docs/11-install-update-and-releases.md),
"Secrets"). The one exception is belfry's public hostname.

## First-time setup

Steps 1 and 2 can be done at any time. Step 3 onwards needs a `secrets.env`
on your machine.

### 1. DNS

Add an **A record** for belfry's hostname pointing at the hosting server's
IPv4 address, and an **AAAA** record too if the server has IPv6. The hosting
panel shows both addresses for the account.

### 2. The hosting panel

1. Using SSH or the file manager, create the domain's document root (it
   becomes `APP_DOCROOT`). It has to exist before the panel offers it.
2. Add belfry's hostname as a domain, with that document root.
3. Turn on Let's Encrypt for it. The `.htaccess` leaves
   `/.well-known/acme-challenge/` alone so that renewal over HTTP keeps
   working; the rest of `/.well-known/` is belfry's OAuth metadata.
4. Create belfry's Postgres database and user, and note the URL for
   `secrets.env`. Check what [`docs/02`](../docs/02-architecture.md), "Open
   questions", asks of the account first: declarative partitioning, an
   advisory lock, and the connection and disk limits.

That is all the Apache setup there is. Shared hosting doesn't allow
`ProxyPass`, so the proxy lives in the `.htaccess`, and every deploy writes
it from `htaccess.template`.

### 3. secrets.env

```sh
cp secrets.env.example secrets.env && chmod 600 secrets.env
```

1. Fill in `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER` and `DEPLOY_SSH_PORT` from
   the hosting panel's SSH page.
2. Nothing else for ssh. Setup and logs reach the server with those three
   values and **your own** ssh keys, as the sibling projects do. No
   `~/.ssh/config` entry is needed, and the deploy key is never used for
   them.
3. Choose a port:

   ```sh
   make prod-ports          # lists free loopback ports; put one in APP_PORT
   ```

4. Mint the deploy key and pin the server's host key:

   ```sh
   make secrets-keygen
   ```

   Compare the fingerprint it prints with the one the hosting panel shows.

### 4. The server

```sh
make sync                # on GitHub's main, up to date: the two below refuse otherwise
make prod-install        # the receiver, receive.conf, and the restricted key line
make secrets-install     # config.toml
```

### The Wi-Fi password key

Saved Wi-Fi passwords (docs/05, "Credentials") are encrypted under a key in
`config.toml`, which never goes in the database or a dump:

```toml
[wifi]
key_id = "k1"
key = "<the output of: head -c 32 /dev/urandom | base64>"
```

Add it only once a belfry that knows `[wifi]` is deployed: an older binary
refuses a config with a section it doesn't know, and wouldn't start.
`belfry -check` then says `wifi passwords encrypted under key k1`. Back the
key up with the other secrets: without it, the saved passwords can't be
read, and have to be typed again. Never change a key in place; to replace
one, a new `key_id` comes with the release that keeps reading the old.

### 5. GitHub

1. Settings → Environments: create **production**. Optionally add yourself
   as a required reviewer, but then every deploy waits for you, and the
   nightly dependency merge gives up on one after an hour and goes red.
2. Settings → Advanced Security: turn on **secret scanning** and **push
   protection**.
3. Settings → Actions → General → Workflow permissions: tick **Allow GitHub
   Actions to create and approve pull requests**. `go-version.yml` opens a
   pull request for each Go patch release, and is refused without it.
4. Settings → Branches: protect `main`, so that a pull request is the only
   way in, for everyone (`CLAUDE.md` §6).
5. Push the deploy secrets and variables:

   ```sh
   make secrets-push        # GitHub's lists are read back afterwards
   ```

The sentinel release key is set up separately, and only when the first
sentinel release is near: [`docs/15`](../docs/15-ci-cd.md), "The release
signing key".

### 6. The first deploy

Re-run the latest Deploy workflow (Actions → Deploy → Run workflow), or
merge anything. Then:

```sh
make deploy-status       # should end with "deployable"
```

### 7. The vault

Save the whole `secrets.env` as one note in your password vault.
`make secrets-check` prints a fingerprint, so you can tell when the vault
copy needs updating.

## Day to day

| | |
|---|---|
| `make sync` | switch to main and bring it up to GitHub's; first, before anything below that sends files |
| `make prod-status` | what is live, and whether it answers |
| `make prod-logs` | the end of the log (`LINES=200` for more) |
| `make prod-restart` | stop and start belfry |
| `make deploy SHA=<commit>` | redeploy a published build by hand, through the same receiver |
| `make prod-install` | after a change to `receive.sh` or `install.sh`, which deploys never touch |
| `make secrets-install` | after a change to the runtime config |

`prod-install`, `secrets-install`, `secrets-push` and `deploy` send
something from this checkout, so they refuse unless it is GitHub's `main`
with no uncommitted changes, and name `make sync` as the fix
(`ALLOW_BRANCH=1` skips the check, deliberately). The read-only commands
run from anywhere.

All of these are for a person at a terminal. Agents run none of them
except `make prod-logs`, which only reads the log (`CLAUDE.md` §6).
