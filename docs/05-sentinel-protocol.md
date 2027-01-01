# 05 — The sentinel protocol

How a sentinel becomes trusted, how it reaches belfry, what it sends, and how
it is told what to do.

## Enrolment

1. **A site admin asks for a code.** In the console, on the site's page:
   *Add a sentinel*, with a name (`a-office`) and a hardware profile.
   belfry makes a one-time **enrolment code** (eight characters, grouped
   `XXXX-XXXX`), valid for 30 minutes, tied to that site and name. The
   request is audited.
2. **On the box**, where the downloaded program is, the first and only
   command a person runs there ([11](11-install-update-and-releases.md)):

   ```
   sudo ./sentinel enrol XXXX-XXXX
   ```

   Enrolment installs the sentinel too: it enrols, copies the program to
   `/opt/sentinel`, makes the service and its user, and starts it.
   Enrolling comes first, so a mistyped or spent code leaves nothing
   installed. It runs as root (on Windows, in an elevated prompt) because
   it installs a service, joins the tailnet and stores the sentinel's keys
   where only the service can read them. The service itself then runs
   unprivileged ([04](04-the-sentinel.md), "Running on the box"). Without
   root it refuses before it spends the code, since a sentinel enrolled but
   not installed would stop at the next reboot; `--no-install`, or a
   `--state` folder of its own, enrols in place instead, for development.

   **belfry's address is built in.** The sentinel's default hub is the
   reference deployment, `belfry.schoenstatt-fathers.us`, a constant in
   one place in the code, so enrolling takes nothing but the code. Another
   deployment passes `--hub belfry.example.org` at enrolment, or builds its
   own sentinels with a different default
   (`-ldflags "-X …/hub.Default=belfry.example.org"`). Once enrolled, the
   sentinel keeps the hub it enrolled with in its settings, and after
   enrolment it talks to belfry only over the tailnet.

3. **The sentinel calls belfry's public enrolment endpoint** over HTTPS (it
   is not on the tailnet yet) and presents the code together with two public keys it has
   just generated: an **Ed25519** key that signs its requests, and an
   **X25519** key to which belfry seals network passwords when it sends
   them (below).
4. **belfry checks the code** (once, unexpired), records the sentinel with
   its public key, and answers with:
   - a single-use, pre-authorised **Tailscale auth key**, tagged
     `tag:sentinel` and `tag:site-<id>`, made through the Tailscale API for
     this enrolment only ([10](10-remote-access.md));
   - belfry's tailnet name;
   - the site's settings: its probe targets ([04](04-the-sentinel.md),
     "Probe targets") and how often to send, named by a version.
5. **The sentinel joins the tailnet** with that key (`tailscale up
   --authkey … --hostname sentinel-<site>-<name>`), stores its private keys
   ("Identity", below), and enables and starts the service. The service
   makes its first call to belfry over the tailnet. belfry checks that the
   caller's Tailscale node carries the tags it issued and that its request is
   signed by the key it registered. The sentinel is **enrolled**; its LED
   turns green.

A code that is wrong, used or expired gets one answer: *not valid*. Five
tries from one source slow it down to one a minute.

**The enrolment call**, `POST /v1/enrol`, unsigned, JSON:

```json
{"code": "ABCD-EFGH", "sign_key": "<base64, 32 bytes>", "seal_key": "<base64, 32 bytes>",
 "version": "v0.1.0", "os": "linux", "arch": "arm64", "hostname": "a-office"}
```

The code may be typed in either case, with or without its hyphen. A good
code is answered `201` with:

```json
{"sentinel": "<id>", "site": "<id>", "name": "a-office", "profile": "pi5",
 "tailnet": {"auth_key": "…", "belfry": "…"},
 "settings": {"batch_seconds": 60, "version": "3f9a1c0e5b7d2a64",
              "probes": {"dns_name": "belfry.example.org",
                         "dns": ["1.1.1.1", "9.9.9.9"],
                         "dot": ["one.one.one.one", "dns.quad9.net"],
                         "http": ["https://belfry.example.org/v1/204",
                                  "http://connectivitycheck.gstatic.com/generate_204"],
                         "ntp": ["pool.ntp.org"]}}}
```

`version` is worked out from the rest of the settings (the first 8 bytes of
the SHA-256 of their JSON, as hex), so the same settings always carry the
same version. A sentinel keeps it and acknowledges it, and belfry sends a
`settings.update` to any sentinel whose version differs from the site's
(below, "Commands").

`GET /v1/204` answers `204 No Content` to anyone, signed or not. It is the
HTTP probe's target on belfry: a sentinel that gets anything else is behind
something that rewrites its traffic.

`tailnet` is absent until belfry has a tailnet; the sentinel then reaches
belfry on the fallback path only. A bad code is `403`; a name another
sentinel took since the code was made is `409`; keys of the wrong length
are `400`.

**A sentinel's name** becomes part of its tailnet host name, so it is up
to 32 lower-case letters, digits and inner hyphens (`a-office`). It is
unique among a site's sentinels in use and its unused codes; retiring a
sentinel frees its name.

**Retiring** a sentinel (console, audited) revokes its key in belfry and
removes its node from the tailnet. It can't send anything after that.

A sentinel leaves in one of three ways, all of them a person's (Claude can
neither retire nor uninstall, [08](08-claude-and-mcp.md)):

- **Uninstall**, on its page in the console: belfry sends it
  `sentinel.uninstall` (below). It sends what is still in its outbox,
  answers *done*, and has its root helper remove it from the machine
  ([11](11-install-update-and-releases.md)). belfry retires it on that
  answer, recorded as the sentinel's own act. A sentinel that is off or out
  of reach gets the command when it is back; until then its page says the
  uninstall is waiting, and a person can retire it instead.
- **Retire**, on its page in the console: its key is revoked at once. If
  it is still running, belfry answers its next request with **410 Gone**
  and `wire.RetiredMessage`, which only its own last key's signature gets
  (any other request is 401 as before, so nobody learns from belfry that a
  sentinel was retired). On a 410 the sentinel has its helper stop it and
  keep it from starting at boot, leaving its files, and logs how to enrol
  it again or remove it. Before this, a retired sentinel was answered 401
  and kept trying forever.
- **`sudo sentinel uninstall`** on the machine: before removing anything,
  it says goodbye with `POST /v1/sentinel/retire`, signed like a batch with
  an empty body, and belfry retires it (204), recorded as the sentinel's
  own act. Asked again, the answer is 410, which counts as done. If belfry
  can't be reached, the sentinel is removed all the same and the command
  says to retire it in the console.

## Identity, and its secrets

A sentinel holds as little as possible:

| Secret | Where | Why |
|---|---|---|
| Its Ed25519 and X25519 private keys | its identity file, readable by the service alone (below) | signing every request to belfry; opening sealed network passwords |
| Its Tailscale node key | `tailscaled`'s own state | belonging to the tailnet |
| Credentials for networks it joins in an active stance | memory only, for the stance's duration | see "Credentials" |
| Its **own** Wi-Fi password, if it reaches belfry over Wi-Fi | the OS credential store; where there is none, memory only, encrypted | see "The sentinel's own connection" |
| The site's secret for hashing MAC addresses in monitor mode | memory only, sent with the monitor stance | [04](04-the-sentinel.md), "Monitor" |

**On Linux, the keys are in the identity file**, `identity.json` in
`/var/lib/sentinel`: mode 0600 in a folder of mode 0700, both owned by the
service's own user, so only the service and root can read them. This was
going to be **systemd credentials** (`systemd-creds`, handed to the
service through `LoadCredentialEncrypted=`), and was set aside when the
installer was built, because on the box sentinels run on it adds nothing:
**a Raspberry Pi has no TPM**, so the encryption key would be the host's
own, root-readable, on the same SD card as the keys. It would keep the keys
out of a copy of the folder, but not from root or from someone holding the
card, and it would split the identity, whose settings the service rewrites,
into a part only root can change. The real protection for a stolen
sentinel is retiring it ([12](12-threat-model-and-privacy.md)). On Windows
it is DPAPI ([13](13-windows-sentinels.md)).

**Run by hand**, for development and fixture mode, a sentinel keeps the same
`identity.json` in its state directory (`--state`; by default
`/var/lib/sentinel`, or `C:\ProgramData\belfry-sentinel` on Windows),
readable only by its owner.

**Its Tailscale node** is `tailscaled`'s on Linux, and embedded in the
sentinel (`tsnet`) on Windows, where the PC may already belong to another
tailnet ([13](13-windows-sentinels.md)).

**Two checks, every request over the tailnet.** The tailnet proves the
request came from the sentinel's node; the signature proves it came from
the enrolled sentinel process on it. Losing either is not enough to
impersonate it. On the fallback path (below) only the signature is checked.

## The sentinel's own connection

A sentinel reaches belfry over whatever connects it to the internet: a
cable (a Pi on PoE or a plug-in supply, a mini PC) or Wi-Fi (a Pi in the far
room, a laptop). Both are supported.

- **Over a cable** there is nothing to set up.
- **Over Wi-Fi on Linux**, the sentinel owns the radio, so it needs the
  network's password before it can enrol. `sudo sentinel uplink wifi
  HOME-MAIN` asks for it at the keyboard, and the sentinel keeps it in the
  OS credential store, so it can rejoin after a reboot. This is the **one
  network password a sentinel keeps at rest**. Where no credential store is
  available, it keeps the password only in memory, encrypted, and after a
  reboot needs it typed again or a cable.
- **On Windows**, the PC's own Wi-Fi connection is Windows', saved the way
  Windows saves it; the sentinel doesn't hold it ([13](13-windows-sentinels.md)).
- **Changing it**: a connect stance with `path: all` changes the uplink only
  for its duration ([04](04-the-sentinel.md)). The saved uplink is changed
  only at the box, with `sentinel uplink`.

## Reaching belfry

- The sentinel **always dials out**. belfry never connects to a sentinel.
- **Over the tailnet**, the usual path: HTTP to belfry's tailnet address,
  inside WireGuard, which already encrypts and authenticates both ends.
  It doesn't use Tailscale's HTTPS certificates, because those publish the
  tailnet's machine names in public certificate logs.
- **The fallback, over the internet (R23).** If the tailnet path fails for
  2 minutes, the sentinel sends its batches to belfry's public hostname over
  ordinary HTTPS instead, and **checks for commands every 60 seconds** there,
  rather than holding a long poll open. It tries the tailnet again every
  5 minutes and goes back to it as soon as it works. belfry records
  `sentinel.fallback` and `sentinel.tailnet_back`, and the console shows
  which path each sentinel is on. SSH sessions need the tailnet; everything
  else works on either path. The LED turns red only when **both** fail.
- **JSON bodies, gzip**, the same on both paths.
- **Every request is signed**: an `Authorization` header carrying the
  sentinel id, a timestamp and an Ed25519 signature over the method, path,
  timestamp and body hash. belfry rejects signatures more than 5 minutes
  off its own clock. Exactly:

  ```
  Authorization: Belfry-Ed25519 id=<sentinel>,ts=<unix seconds>,sig=<base64url, unpadded>
  ```

  where `sig` signs the five lines `belfry-request-v1`, the method, the path
  with its query, the timestamp, and the hex SHA-256 of the body **as
  sent** (compressed, if it was). belfry checks the signature before it
  decompresses or parses anything. Any failure is `401` with no reason
  given; the reason goes to belfry's log. A replay within the five minutes
  does nothing: batches are deduplicated by sequence number.
- **The clock comes from belfry when it must.** Every answer from belfry
  carries its time (the `Date` header, and `GET /v1/time`, which needs no
  signature). A sentinel whose request is rejected for its time, or whose
  clock differs from belfry's by more than a minute, signs with belfry's
  time plus the elapsed time instead of its own, and keeps reporting its own
  clock's offset (R11). So a Pi with no clock battery and no NTP still
  reports, and reports that its clock is wrong.

## What is sent

`POST /v1/sentinel/batch`, about once a minute, or sooner when there are
events:

```json
{
  "protocol": 1,
  "sentinel": "s_01H…",
  "version": "v0.4.2",
  "seq_from": 18231, "seq_to": 18290,
  "capabilities": [{"iface": "eth0", "vlan": true},
                   {"iface": "wlan0", "wireless": true, "bands": ["2.4", "5", "6"], "monitor": true}],
  "items": [
    {"seq": 18231, "kind": "observation", "at": "2026-01-05T10:01:00Z",
     "iface": "wlan0", "metric": "wifi.rssi_dbm", "stance": "passive",
     "n": 6, "min": -71, "max": -64, "mean": -67.5, "last": -66},
    {"seq": 18230, "kind": "observation", "at": "2026-01-05T10:01:00Z",
     "iface": "wlan0", "target": "1.1.1.1", "metric": "probe.dns.ms", "stance": "passive",
     "n": 1, "min": 14.2, "max": 14.2, "mean": 14.2, "last": 14.2},
    {"seq": 18232, "kind": "event", "at": "2026-01-05T10:01:12.418Z",
     "iface": "wlan0", "type": "join.disconnected",
     "body": {"bssid": "00:00:5e:00:53:1a", "reason": 3, "after_ms": 92,
              "phase": "post_handshake", "locally_generated": false}},
    {"seq": 18233, "kind": "log", "at": "2026-01-05T10:01:12.401Z",
     "source": "wpa_supplicant", "line": "wlan0: CTRL-EVENT-DISCONNECTED bssid=… reason=3"},
    {"seq": 18234, "kind": "link", "at": "…", "iface": "wlan0", "state": {…}},
    {"seq": 18235, "kind": "scan", "at": "…", "iface": "wlan0", "aps": [ … ]},
    {"seq": 18236, "kind": "port", "at": "…", "iface": "eth0", "state": {"bpdus": 30, "root": "1000.02005e005301", …}}
  ]
}
```

- **`stance`** is the active stance the sentinel is running,
  `{"id", "stance", "until"}`, in every batch while it runs; absent while
  it is passive.
- **`failing`** is every probe target failing now,
  `[{"probe": "dns", "target": "192.0.2.53", "iface": "wlan0", "since": "…"}]`,
  in every batch: the target and interface its `probe.failing` event named
  (`iface` is left out when it named none), and since when. An empty list
  says nothing is failing. It is **absent** while the sentinel can't say yet
  ([04](04-the-sentinel.md), "What the probes send"), and from a sentinel too
  old to send it. belfry uses only the last batch's, and takes a list of more
  than 128 as absent. What it does with it is in
  [07](07-events-and-alerts.md), "When rules are checked".
- **`capabilities`** is what each watched interface can do: `wireless`;
  a radio's `bands` (those its regulatory rules leave it a channel on)
  and whether it can do `monitor` mode; and whether a wired one can carry
  `vlan` subinterfaces (Linux; not Windows). It rides in the first batch
  after the sentinel starts and in the first after it changes (a USB radio
  plugged in), until belfry has stored it, and is left out otherwise.
  belfry keeps the last it got, at most 64 interfaces and only the bands
  it knows, shows it on the sentinel's page and in `get_sentinel`, and
  offers only the stances it allows. `[]` says no interface is watched;
  absent says nothing.
- **A link's `state`** is the interface as the link reader read it
  ([04](04-the-sentinel.md)): `up`, `carrier`, `mac`, `addresses` (with
  prefixes, IPv4 first), `gateway`, `speed_mbps` and `duplex` (wired),
  `vlan`, `wireless`, and for an associated Wi-Fi interface `ssid`,
  `bssid`, `band` (`2.4`, `5`, `6`), `channel` and `freq_mhz`. A field
  with nothing to say is left out. An interface that went away is sent
  once with an empty state. These are also the identity hints a link
  gives: its MAC and addresses at any time ([08](08-claude-and-mcp.md)).
- **A scan's `aps`** lists what a radio heard, strongest first: `ssid`,
  `bssid`, `band`, `channel`, `freq_mhz`, `signal_dbm`, `security`, `ft`
  (fast roaming offered, left out when not), `pmf` (`required`, `capable`
  or `off`) and `age_s`, how long ago it was last heard
  ([04](04-the-sentinel.md), "What the scan reader sends"). A scan that
  heard nothing sends `"aps": []`. A scan that failed (a radio blocked by
  rfkill, an interface that is down) with nothing heard in the last two
  rounds sends no scan item at all, and says why in the sentinel's
  journal: an empty list would claim the air is empty. So does a scan of
  the sentinel's own that heard nothing new while its radio is associated
  with a network, since the radio plainly hears that one; it says so in
  the journal once. A radio associated with nothing that hears nothing
  sends `[]`. v0.1.0 left out an
  empty `aps` and an empty `state`; belfry takes either missing document
  as `[]` or `{}`.
- **A port's `state`** is a minute of port listen on one wired interface
  ([04](04-the-sentinel.md), "What port listen sends"): `bpdus` and `tcs`
  (how many BPDUs, and how many said the topology changed); `root`,
  `bridge` and `proto`, the last BPDU's root bridge and sending bridge as
  Linux writes a bridge id (`1000.02005e005301`, the priority in hex, a
  dot, the MAC) and its protocol; `lldp`, the neighbour whose announcement
  holds now (`chassis`, `port`, `name`, `port_desc`, as it sent them);
  `dhcp`, each server whose reply reached the port (`server`, its
  identifier; `mac`; `n`; the last reply's `offered` address and
  `router`); `ras`, each IPv6 router heard (`router`, `mac`, `n`,
  `lifetime`, `prefixes`). A field with nothing to say is left out; a
  minute that heard nothing is `{}`, and still sent. belfry keeps it in
  the month's partition, as it keeps links and scans; a belfry older than
  this drops the kind as one it doesn't know.
- **A network's name** (`ssid`, in a link's state and in a scan) is sent
  as text: NUL bytes are left out and bytes that aren't UTF-8 become
  U+FFFD, since an SSID is any 32 bytes and neither JSON nor Postgres
  takes every one. A hidden network has an empty `ssid`, whether it sent
  no name or a name of NUL bytes. belfry also takes NULs out of any JSON
  an item carries, rather than refusing the item, for sentinels older than
  v0.1.1 that sent names as heard.
- **`target`** names the server a probe's observation or event is about,
  as the site's settings name it, or `gateway` for the link's own; it is
  absent from items about no one server. Each target is its own series:
  two DNS servers are two `probe.dns.ms` observations a minute, not one
  ([04](04-the-sentinel.md), "Passive").
- **Sequence numbers** are the sentinel's own, increasing forever. belfry
  stores the highest it has accepted per sentinel and **ignores repeats**,
  so resending after a timeout is always safe.
- belfry answers with the highest sequence number it has stored
  (`{"stored": 18290, "time": "…"}`). The sentinel deletes up to that point
  from its outbox.
- **What belfry won't keep** it drops and still acknowledges, so the
  sentinel doesn't send it forever: an item of a kind it doesn't know, a
  `test` item that names no test run of its sentinel's, an item stamped more than 35 days
  ago or more than a day ahead, a log line or JSON body too large (4 KB and
  64 KB), a JSON body holding a NUL character, an item whose values the
  database refuses (a number beyond its range). The rest of the batch is
  kept. belfry logs how many it dropped.
- **Size**: a batch is at most 1 MB as sent and 16 MB unpacked. Send gzip
  (`Content-Encoding: gzip`) or plain JSON.
- **A protocol belfry no longer takes** is answered `426`, and still
  counts as a heartbeat with its version; its items wait in the outbox.
- **Heartbeat**: an empty batch at least once a minute. Two minutes of silence
  is a `sentinel.silent` event; five is `sentinel.offline`
  ([07](07-events-and-alerts.md)).
- **Test results** (a join loop's attempts, a walkabout's samples) are sent
  as items of kind `test`, linked to the test run. A walkabout's carry
  `stance: walkabout`, so they go out within seconds, like any active
  stance's: the walkabout page shows the live link from them. Built: the item's `run`
  is the run's id, `type` says what it is (`join`), and `body` holds it.
  belfry keeps them as the run's samples, for 90 days.
- **Identity hints** (its MAC addresses, addresses, hostname) are sent at
  start and whenever they change.

## Commands

`GET /v1/sentinel/commands?wait=50` is a **long poll**: belfry answers as
soon as there is a command, or with nothing after 50 seconds, and the
sentinel asks again. A command therefore reaches a connected sentinel within
a second or two, which is what lets Claude step through connect stances in
one conversation ([08](08-claude-and-mcp.md)). While a connect stance is
starting, the sentinel sends its join phases and first probes at once, in a
batch of their own, rather than waiting for the minute. Commands:

| Command | Body |
|---|---|
| `stance.set` | the stance, its parameters, `until` (an absolute UTC time), and the audit id. Built: `{"id", "stance", "params", "until", "sealed", "audit"}`, id `stance-<id>`; `sealed` is a network password sealed to the sentinel, when the stance needs one |
| `stance.set` for segmentation | its `params` are `{"iface", "vlans": [{"id", "name", "gateway", "must", "must_not"}], "run"}`, each target `{"host"` or `"vlan"` or `"internet", "port", "label"}`, label as the declared state writes it ([06](06-sites-and-declared-state.md)) |
| `stance.stop` | revert to passive now. Built: `{"id"}`, id `stop-<id>` |
| `check.now`, `scan.now` | run the probes, or scan, at once and send the results ([08](08-claude-and-mcp.md)). Built: no body |
| `ssh.listen` | Windows only: forward the tailnet's port 22 to the local OpenSSH server for one person until a time ([13](13-windows-sentinels.md)) |
| `settings.update` | probe targets, cadences, log filters, the update hold, the weak signal |
| `place.tag` | for a walkabout: the place name and time, tagged by a person on a phone. Built: `{"run", "tag", "place", "at"}`, id `tag-<run>-<tag>`; the sentinel stamps each sample with `tag` from then on. belfry keeps the tags and sends the current one until the sentinel answers it: after an undo, that is the tag before, or `tag` empty (id `tag-<run>-none`) when none is left |
| `update.check` | look for a new release now ([11](11-install-update-and-releases.md)) |
| `sentinel.uninstall` | none: remove yourself from the machine ("Retiring", above) |

The sentinel acknowledges each command (`POST /v1/sentinel/ack`) with
*accepted*, *refused* (with why: no such radio, a stance already running,
not supported by this hardware), or *done*.

**The calls.** Both are signed like a batch; the commands request is signed
over its path with the query and an empty body.

```
GET /v1/sentinel/commands?wait=0
→ 200 {"commands": [{"id": "settings-3f9a1c0e5b7d2a64", "kind": "settings.update",
                     "body": {"batch_seconds": 60, "version": "3f9a1c0e5b7d2a64", "probes": {…}}}]}

POST /v1/sentinel/ack
{"acks": [{"id": "settings-3f9a1c0e5b7d2a64", "outcome": "done"}]}
→ 204
```

- `wait` is at most 50 seconds; more is treated as 50. `wait=0` answers at
  once. belfry answers a held request as soon as a command appears, such as
  the moment an admin saves the site's probe targets. When belfry is
  stopping, as on every deploy, it answers held requests at once with no
  commands, and the sentinel asks the new one.
- **As built, until there is a tailnet**, the sentinel long-polls over the
  public address, the only path it has, so commands reach it within a
  second or two there too. It asks again at once after each answer (at
  most once a second). A request that fails is followed by plain
  `wait=0` requests after a pause that starts at 5 seconds and doubles to
  a minute, until one works and the long poll resumes. Something between
  the sentinel and belfry, such as the hosting's proxy, may end a held
  request before belfry answers it; a long poll that fails after being
  held 10 seconds or more halves the wait the sentinel asks for, down to
  10 seconds, for as long as it runs. Sentinels released before this ask with
  `wait=0` once a minute.
- **Stances, as built.** belfry sends `stance.set` until the sentinel
  answers it: *accepted* once it has started the stance (belfry then
  forgets any sealed password it held for it), or *refused* with why, which
  ends the stance. A new `stance.set` replaces the stance that runs without
  passing through passive, and the same one again is already running.
  `stance.stop` is sent while a person's stop stands; the sentinel ends the
  stance and answers *done*. A stance ends by itself at its `until`, when
  it finishes, or when belfry hasn't answered the sentinel for 10 minutes,
  and the sentinel says so with `stance.ended` or `stance.reverted`
  ([07](07-events-and-alerts.md)).
- **`check.now` and `scan.now`, as built**, have no body. The sentinel
  answers *done* as soon as it has started. `check.now` runs a round of
  the passive probes at once (the gateway, then every DNS, DoT and HTTP
  target), and the same round over a connect stance's radio while one
  runs; each round ends with a `check.ran` event naming its interface.
  `scan.now` scans every radio anew, even when what the kernel heard
  is fresh, and ends with `scan.ran`. Both events go within seconds, and
  take what the round found with them. A sentinel with nothing to probe
  or scan with, such as one replaying a fixture, refuses; one released
  before these commands refuses them as unknown, with its version.
- A command is sent again on every request until it is acknowledged, so a
  sentinel may see one twice and treats the second like the first. One ack
  carries at most 100 answers.
- **`update.check`**, with the id `update-check`, is sent after any
  settings.update while a person's *Check for updates now* stands, and
  cleared by any answer. The sentinel looks for a release at once
  ([11](11-install-update-and-releases.md)); one that doesn't update
  itself (a development build, or not the installed service) refuses it.
- **`settings.update`** carries the site's settings whole, including
  `update_hold`, the highest release the site's sentinels may install
  (absent for none), and `thresholds`, the part of the site's declared
  thresholds a sentinel judges itself: today `{"weak_dbm": -70}`, absent
  while the site declares none ([06](06-sites-and-declared-state.md)). A
  sentinel ignores a member it doesn't know, so an older one keeps its own
  default. Approving a version of the declared state wakes the site's
  sentinels, so new thresholds reach them within a long poll. belfry sends it
  whenever the version the sentinel last acknowledged differs from the
  site's, so a sentinel that was off when the settings changed gets them
  when it is back, and one enrolled before a change gets it at once. The
  sentinel saves them with its identity before it answers *done*, so a
  restart keeps them; if it can't save them it doesn't answer, and gets
  them again. A *refused* settings.update is recorded as answered, so the
  same settings aren't sent every minute to a sentinel that can't use them;
  changed settings go out again. belfry logs the refusal.
- **`sentinel.uninstall`**, with the id `uninstall`, is sent alone while a
  person's request for it stands: nothing else matters to a sentinel about
  to go. The sentinel removes itself only once belfry has its *done*, since
  belfry retires it on that answer and would otherwise keep asking a
  sentinel that is gone. If the acknowledgement is lost and the sentinel's
  next request is answered 410, it removes itself then. A *refused*
  uninstall stays asked for; its page shows it until a person retires it.
- A command of a kind the sentinel doesn't know is refused, with its
  version in the reason, and the others in the same answer are still done.

## Credentials for networks to join

A connect or join loop needs the password of the network it joins. Claude
starts both directly ([08](08-claude-and-mcp.md)), so the site's passwords
must already be in belfry when it does:

- **Wi-Fi passwords only.** An admin types the password of each of the
  site's own networks once, in the site's settings. These are the only
  network secrets belfry holds. **It never holds a controller's or a
  network device's login** (a UniFi account, a switch's password, an SSH
  key to a gateway); those stay with the people and with Claude's controller
  tool ([01](01-overview.md), "What it is not").
- **Encrypted at rest.** belfry encrypts each password (AES-256-GCM) with a
  key from its runtime secrets, which lives outside the database. A copy of
  the database, or of its backup dump ([11](11-install-update-and-releases.md)),
  holds no readable password.
- **Sealed in transit.** A stance's command carries the password sealed to
  that sentinel's X25519 key (an anonymous NaCl sealed box,
  `golang.org/x/crypto/nacl/box.SealAnonymous`), so it never sits readable in the command
  queue or a log. The sentinel opens it, holds it in memory for the stance,
  and forgets it on revert. A sentinel enrolled later can use the site's
  passwords at once.
- **Never shown.** Once saved, a password can be replaced or removed, not
  read back, in the console or through MCP. Claude never sees one. A
  proposal to join a network that isn't the site's says so, and the admin
  types its password on approval ([12](12-threat-model-and-privacy.md)).

**As built.** An admin saves a network's password on the site's *Wi-Fi
passwords* page: a network name of 1 to 32 bytes (a hidden network's real
name) and a password of 8 to 128 characters. Saving one for a name that has
one replaces it. The page lists names, who set each and when, and nothing
else. Each password is encrypted under the key in belfry's `config.toml`
(`[wifi] key`, 32 random bytes in base64), with a fresh nonce, bound to its
site and network name so a row copied to another doesn't open, and stored
with the name of its key (`key_id`). A new key can be added later and the
old one kept to read what it encrypted, so nothing has to be re-encrypted
at once. Without a key, belfry runs and the page says passwords can't be
saved. Saving is audited as `credential.set` and removing as
`credential.remove`, naming the network and never the password. belfry
opens a password only to seal it to one sentinel's key for one stance, and
drops the sealed copy once the sentinel has accepted it.

## Working offline

- The outbox keeps everything until belfry acknowledges it, up to **7 days or
  500 MB**, whichever comes first. Beyond that, the oldest observations are
  dropped before any events or logs.
- An active stance whose `until` passes while offline reverts anyway.
- Clock: if the sentinel's clock is off by more than a minute, it says so in
  every batch, stamps its items with corrected times ("Reaching belfry"),
  and belfry flags them.

## Versions

- `protocol` is a small integer, raised only for a change an older peer can't
  ignore. belfry accepts the current version and the one before it, so
  sentinels can update after belfry.
- New fields may appear in any version; both sides ignore fields they don't
  know.
- A sentinel too old to speak to belfry still sends heartbeats with its
  version, so belfry can say *needs update* rather than *offline*.

## Open questions

- On a Linux box with a TPM, should the keys move into systemd credentials
  bound to it, which would keep them from someone holding the disk? Not on
  a Pi, which has none ("Identity, and its secrets").
- Long poll or a WebSocket for commands over the tailnet? A long poll is
  plainer and goes through anything; a WebSocket is quicker for walkabout
  tags. A 50-second poll that returns at once is probably quick enough.
- Should enrolment be possible without the public endpoint, with the admin
  pasting a Tailscale auth key and the code on the box? That would be useful
  if belfry's public face is down.
