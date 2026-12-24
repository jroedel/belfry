# 11 — Install, update and releases

There are two very different targets. **belfry** is one server, deployed
whenever `main` changes. **Sentinels** are many small boxes at sites nobody
visits often, so they keep themselves up to date, carefully and unattended.

## belfry: push to deploy

- **The host**: shared hosting with no root. A static binary listens on a
  loopback port; the account's Apache proxies the public hostname to it
  through `.htaccess` (`[P]`); TLS comes from the hosting panel (Let's
  Encrypt). A cron-run supervisor script (`@reboot` and every 5 minutes)
  keeps it running. Postgres is the account's.
- **A merge to `main` is a deploy.** CI tests, builds one static
  `CGO_ENABLED=0` binary, and publishes it as a prerelease named
  `build-<sha12>` with its checksums. CI then connects with a deploy key
  that can run only one receiving script on the server. That script fetches
  exactly that build, verifies it, and runs:
  1. **pre-flight**: the new binary runs `belfry -check` against the live
     configuration and database: the configuration parses, Postgres
     answers, migrations would apply, and no breaking migration stands in
     its way ([02](02-architecture.md));
  2. **stop if superseded**: if a newer commit has reached `main`, this one
     steps aside;
  3. **back up**: a Postgres dump (below);
  4. **swap** the binary under the supervisor's lock, and start it; it applies
     migrations under its advisory lock;
  5. **check** `/healthz` on the loopback port, then the public hostname
     from outside.
- **Rollback**: if the health check fails, the server goes back to
  `.last-good` and keeps the bad build as `.failed`. Migrations only add
  ([02](02-architecture.md)), so the previous binary still runs on the
  newer schema. A release with a breaking migration says so, and is rolled
  back by restoring the dump, by a person.
- **Backups**: before every deploy and every night, a dump of everything
  except the raw 90-day partitions (1-minute observations, log lines, scans,
  link rows, test samples). That includes people, sites, declared state,
  saved Wi-Fi passwords (still encrypted), the 2-year rollups, events, test
  runs and the audit log. The key that decrypts the passwords is never in a
  dump; it is backed up with the other secrets, by a person, somewhere else.
- **Secrets** (the database URL, the mail relay, the Tailscale API
  credential and tsnet auth key, the OAuth signing key, the key that
  encrypts saved Wi-Fi passwords) never pass through GitHub. A person sends
  them straight to the server. The deployment's account, paths and
  credentials live in its own secrets file and in CI variables, never in
  tracked files. The one exception is belfry's public hostname, which the
  sentinel carries as its default ([05](05-sentinel-protocol.md)).
- **One deploy at a time**: a `production` environment with
  `concurrency: deploy-production`, never cancelled midway.

## Verifying a release by hand

Releases sign `SHA256SUMS` in the **SSH signature format**
(`ssh-keygen -Y sign`, namespace `belfry-release`) with the release key
(below). The key's public half is in the repository's `allowed_signers` file
and on the install page. A fresh box verifies with tools it already has,
the `ssh-keygen` that comes with OpenSSH on Linux and on Windows 10 and
later:

```
ssh-keygen -Y verify -f allowed_signers -I release@belfry -n belfry-release \
  -s SHA256SUMS.sig < SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

The sentinel checks the same signature in Go when it updates itself.

## Installing a sentinel

A sentinel is run once, by a person, and never touched again. On Raspberry
Pi OS Lite (64-bit), or any systemd Linux (Windows:
[13](13-windows-sentinels.md)):

1. On the site's page in the console, **Add a sentinel**. The page shows
   an enrolment code and the two lines to run.
2. Put the program on the box: `sentinel-linux-arm64` (or `-amd64`) from
   the latest GitHub release, verified as above, renamed `sentinel`.
3. In that folder:

   ```
   chmod +x sentinel
   sudo ./sentinel enrol --hub belfry.example.org ABCD-EFGH
   ```

   That is the whole installation. It enrols with belfry first, so a
   mistyped or spent code leaves nothing installed, and then:
   - copies the program to `/opt/sentinel/sentinel`, owned by root;
   - makes the system user `sentinel`, with a group of its own and no
     login;
   - gives that user `/var/lib/sentinel` (mode 0700), which holds the
     identity, its keys and the outbox ([05](05-sentinel-protocol.md));
   - writes three systemd units in `/etc/systemd/system`:
     `sentinel.service`, which runs `sentinel run` as `sentinel` with
     `CAP_NET_ADMIN` and `CAP_NET_RAW`, restarts it whenever it stops, and
     starts it at boot, and `sentinel-helper.path` and
     `sentinel-helper.service`, the root helper ([04](04-the-sentinel.md),
     "Running on the box");
   - runs that service in the group `systemd-journal`, and, where the
     system's own `wpa_supplicant` lets a group use its control sockets, in
     that group too: the group of `/run/wpa_supplicant` or
     `/var/run/wpa_supplicant`, `netdev` on Raspberry Pi OS. That group may
     reconfigure the system's Wi-Fi as well as listen to it. It is given
     because on such a system the link radio's join phases exist nowhere
     else ([04](04-the-sentinel.md), "What the join reader sends"). It is in
     the unit, not given to the user, so uninstalling takes it away. A
     sentinel installed by an earlier version gets the group about 10
     minutes after it starts the first version that refreshes its units
     ("Sentinels update themselves", step 10), or at once with
     `sudo /opt/sentinel/sentinel install`. **To check it**, look at the service, not the user:
     `sudo -u sentinel wpa_cli -i wlan0 status` still answers "Permission
     denied", because the user isn't in the group; the running service is.
     `journalctl -u sentinel | grep "following joins"` shows
     `following joins iface=wlan0 ctrl=/run/wpa_supplicant/wlan0` once it
     reads the socket, and `grep Groups /proc/$(systemctl show -p MainPID
     --value sentinel)/status` lists the group's number among the
     service's;
   - for each Wi-Fi radio that doesn't carry the box's default route (a
     **stance radio**: on a Pi on Ethernet, `wlan0`), writes
     `/etc/sentinel/wpa_supplicant.conf` and the unit template
     `sentinel-wpa@.service`, and starts `sentinel-wpa@wlan0`: a
     wpa_supplicant of the sentinel's own, running as root as
     wpa_supplicant must, with no network of its own and its control
     socket in `/run/sentinel-wpa`, which only the group `sentinel` may
     use. Where NetworkManager runs, it writes
     `/etc/NetworkManager/conf.d/90-sentinel.conf` so NetworkManager
     leaves those radios alone, and reloads it. A connect stance joins
     networks through that wpa_supplicant ([04](04-the-sentinel.md),
     "Connect"). The radio the box reaches belfry over is never one;
   - where udev runs, writes `/etc/udev/rules.d/90-sentinel-led.rules`,
     which at every boot lets the group `sentinel` write the `brightness`
     and `trigger` of the LEDs the sentinel shows its state on (a Pi's
     own `ACT` and `PWR`, or `led0` and `led1`, and an RGB LED named
     `sentinel:red`, `sentinel:green` and `sentinel:blue`), reloads udev,
     and does the same at once for those already there
     ([04](04-the-sentinel.md), "The LED"). `sentinel uninstall` removes
     the rule and gives the files back to root;
   - enables them and starts the service.

   It prints where everything is. Without `sudo` it refuses before it
   spends the code. Run on a box where a sentinel is already enrolled, it
   refuses and says to uninstall first.

Afterwards, `systemctl status sentinel` shows it running, and
`journalctl -u sentinel -f` follows its log. The site's page in the console
shows it heard from within a minute. After a reboot, it reports again on
its own.

**After an update that brings something to install** (stance radios came
with connect, the LED's udev rule with the LED), run `sudo
/opt/sentinel/sentinel install` once: self-update replaces the program,
but never changes the system around it. It says which radios it set up.

**To replace the binary** before self-update exists, put the new one on the
box and run `sudo ./sentinel install`. It swaps the program in place,
rewrites the units if they changed, and restarts the service. On a box
where a sentinel was enrolled by hand, as root, into `/var/lib/sentinel`,
it adopts that identity and starts it. On a box with none, it installs and
waits: the service starts once `sudo /opt/sentinel/sentinel enrol …`
gives it an identity.

**To remove it**, press **Uninstall** on its page in the console and
confirm. Within a minute, while it is running, it sends what it hasn't yet,
asks its root helper to remove it, and is retired in belfry. On the box,
`sudo /opt/sentinel/sentinel uninstall` does the same: it tells belfry, so
belfry retires it, then stops and removes the units, `/opt/sentinel`,
`/var/lib/sentinel` with the identity, and the user. Nothing is kept: an
identity is no use once its sentinel is retired. If a step fails, it
carries on with the rest and says what failed, and running it again
removes what is left.

**To stop it without removing it**, press **Retire** instead. The sentinel
stops the next time it calls belfry, and doesn't start at boot; its files
stay. To bring it back, uninstall it on the box and enrol it again with a
new code, as the first time; it comes back as a new sentinel
([05](05-sentinel-protocol.md), "Retiring").

Still to come, with the milestones that need them: Tailscale and joining
the tailnet at enrolment, `sentinel uplink wifi` for a box that reaches the
internet over Wi-Fi ([05](05-sentinel-protocol.md), "The sentinel's own
connection"), and the `sentinel-ssh` user ([10](10-remote-access.md)).

## Sentinels update themselves

Unattended, because nobody will remember to visit a box in a cupboard. The
work is split so that the service never needs root: the **service** finds,
downloads and checks a release; the **root helper** installs it, when the
service asks with an `update` request ([04](04-the-sentinel.md), "Running
on the box").

1. **When**: every 6 hours, with up to an hour of random delay so a site's
   sentinels don't all update together; also on `update.check` from belfry.
   **Only while passive**: never during an active stance or an SSH session.
   A check that comes while a stance runs, `update.check` included, is
   skipped and logged; the next one, at most 6 hours later, tries again.
2. **Ask GitHub** for the latest release. Refuse drafts and pre-releases
   (belfry's `build-*` prereleases are never sentinel releases). Accept only a
   strict `vX.Y.Z` newer than this one, and not on the local **refused**
   list. A development build never updates.
3. **Respect the site's hold**: belfry can hold a site's sentinels at a
   version, the highest release they may install. An admin sets or lifts it
   on the site's page; belfry sets it itself, to the version a sentinel went
   back to, when one rolls an update back, unless a hold at or below that
   already stands. The hold reaches the sentinels in their settings
   (`update_hold`, [05](05-sentinel-protocol.md)), so a sentinel needs no
   extra call to learn it, and one that was off gets it with its settings
   when it is back. A release past the hold waits.
4. **Download and verify** (the service), into `/var/lib/sentinel/update/`.
   `SHA256SUMS` and `SHA256SUMS.sig` first. The signature is checked as
   `ssh-keygen -Y verify -n belfry-release` would check it, against the
   **public key compiled into the binary**, before any hash in the file is
   believed, so a release that isn't genuine costs two small requests.
   Then the asset for this system is downloaded (at most 256 MiB, within
   10 minutes), hashed as it streams, and compared with its line in the
   signed file. The release has the real key and the tests a test key, and
   a release gate checks the built binaries carry the real one.
5. **Ask the helper**: the service drops an `update` request
   ([04](04-the-sentinel.md), "Running on the box"), which starts it.
6. **Verify again and smoke-test** (the helper, as root): the same checks
   from the staged files alone, because the helper trusts nothing in a
   folder the service can write. It reads only regular files, never
   following a symbolic link, none larger than a release has. Then it
   copies the binary to `sentinel.new`, runs `sentinel.new version`, and
   requires this system's architecture and a version **newer than its
   own** and not refused. `SHA256SUMS` names files, not versions, so the
   version is taken from the signed binary itself: an old release,
   genuinely signed and offered again, can't take a sentinel backwards.
7. **Swap** (the helper) with two renames in `/opt/sentinel/` (`sentinel`
   → `sentinel.old`, `sentinel.new` → `sentinel`), undoing the first if the
   second fails.
8. **Restart under probation** (the helper): it records the probation in
   `/var/lib/sentinel-helper/`, which only root writes, arms a one-shot
   timer (`systemd-run --unit=sentinel-rollback --on-active=3m`) that runs
   **the old binary's** `helper rollback`, so a new version too broken to
   run is still rolled back, and restarts the service. The new process
   writes `/var/lib/sentinel/update/healthy` as soon as belfry acknowledges
   its first batch.
9. **Keep or roll back**, when the timer fires: a marker written after
   probation began keeps the new version and removes `sentinel.old`.
   Otherwise `.old` goes back, the version joins the **refused** list
   (`/var/lib/sentinel-helper/refused`, the last ten), and the service
   restarts. Either way the outcome is left in
   `/var/lib/sentinel-helper/last.json`, and the service reports it to
   belfry once, as `sentinel.updated` or `sentinel.update_rolled_back`
   with `{"from": …, "to": …}`. belfry then holds a rolled-back version for
   the whole site.
10. **Bring the units up to date**: an update replaces the binary and
    nothing else, so a later version that writes `sentinel.service`
    differently (#85 added the supplicant's group) asks for it. At its
    first update check of each run, about 10 minutes after it starts, the
    service drops a `refresh` request, and the helper, which is now the
    new binary, rewrites the three units as it would write them. If
    `sentinel.service` changed it reloads systemd and restarts the
    service once. The run after that asks again and nothing changes, so
    nothing restarts. The helper refuses while an update is on probation,
    and the service doesn't ask then, or while a stance runs. The rollback
    is the old binary and puts back the binary alone, so a unit written
    during probation could keep the old version from starting, with nobody
    there to fix it.

Only the installed service of a release build updates itself: a
development build (`v0.0.0-…`), a build without a release key, or a
sentinel run by hand logs why it doesn't, once, at start, and refuses
`update.check`. Installing by hand (`sudo sentinel install`) during a
probation ends it: the binary a person installs is the one kept.
`journalctl -u sentinel-helper -u sentinel-rollback` shows what the helper
did.

## Releases and CI

- **Every pull request**: `go vet`, `staticcheck`, tests for both binaries
  (the sentinel's on Linux and Windows runners), cross-builds for
  linux/amd64, linux/arm64, windows/amd64 and windows/arm64, and the scrub
  check for real data ([12](12-threat-model-and-privacy.md)).
- **belfry**: every merge to `main` deploys (above).
- **Sentinels**: a release is a tag `vX.Y.Z` made deliberately, not every
  merge, because sentinels update unattended. A person runs the Release
  workflow on `main` and chooses which part of the version to raise; the
  workflow makes the tag, and nobody tags by hand. The release job builds
  the four targets, writes `SHA256SUMS`, and signs it.
- **How the pipeline does all this**, and which sibling each piece came
  from: [15](15-ci-cd.md).
- **The release signing key** is an Ed25519 key whose private half is a
  GitHub Actions secret, used only by the release job. **It is created and
  set by a person, never by an agent.** Its public half is compiled into the
  sentinel and published in `allowed_signers`.
- **Testing without a site**: the sentinel has a **fixture mode** that replays
  recorded link, scan, log and port events (invented ones, in the
  repository) instead of reading real interfaces, so CI and development can
  exercise everything up to belfry without radios. Against a belfry on
  this machine (`make db-up`, `make dev`), with a code from *Add a
  sentinel* on a site's page:

  ```
  go run ./cmd/sentinel enrol --hub http://localhost:8470 --state ./sentinel-state ABCD-EFGH
  go run ./cmd/sentinel run --state ./sentinel-state --fixture testdata/fixtures/a-hall.jsonl --every 10s
  ```

  The site's page then lists `a-hall` as heard from, and its reports are in
  belfry's tables. A fixture file is JSON lines, each an item as the
  protocol carries it ([05](05-sentinel-protocol.md)) without `seq` or
  `at`, and how long to wait after it:
  `{"after_ms": 1000, "item": {"kind": "event", "iface": "wlan0", "type": "link.up"}}`.
  Lines starting with `#` are comments. The file replays from the top when
  it ends. `--hub` takes plain `http://` only for this machine; anywhere else
  it is `https`. With `--fixture`, nothing touches the network the machine
  is on. Without it, `sentinel run` runs the passive probes against the
  site's targets ([04](04-the-sentinel.md)), so it is run only on a network
  its admins are authorized to test.
- **`sentinel version`** prints one line, which the release workflow's gate
  reads: `sentinel v0.1.0 linux/arm64 release-key SHA256:…`, the last word
  being the compiled-in release key's fingerprint as `ssh-keygen -l` prints
  it, or `none` for a build without one.

## Open questions

- belfry's own updates are push-to-deploy; should belfry also refuse a
  sentinel protocol older than the one before current ([05](05-sentinel-protocol.md)),
  or just flag it?
- Is the nightly dump within the account's limits for time and space, and
  where are dumps kept and for how long?
- How are sentinels tested on real hardware before a release: a lab Pi and
  a lab Windows PC running every release candidate for a day?
