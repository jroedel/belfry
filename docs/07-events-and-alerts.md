# 07 — Events and alerts

## Events

An event is anything discrete that happened. Sentinels send most of them;
belfry raises the rest (drift, silence, stance expiry). Every event has a
type, a time, a site, usually a sentinel and an interface, a JSON body, and,
where it applies, an **episode**: a key that groups an event with the events
that continue or end it ("DoT failing" … "DoT recovered").

**Episodes** are keyed, when belfry stores the event, by what the event is
about:
- `probe:<interface>:<probe>:<target>` for a probe's failing, recovered
  and stopped;
- `link:<interface>` for `link.*` and `join.*`;
- `sentinel` for silent, offline and back;
- `clock` for the clock;
- `drift:<part>:<item>:<field>` for a drift's opening and clearing;
- `scan:new:<network>` for `scan.new_network`.

Everything else stands alone. MCP's `events` shows each event's episode.

**Silent, offline and back.** Every minute belfry looks at when it last
heard each sentinel in use. Two minutes of quiet is `sentinel.silent`, five
is `sentinel.offline` (a sweep that missed the silent one says offline
alone), each with `last_seen` and `quiet_s` in its body. The first batch
afterwards is `sentinel.back`, with what it `was` and how long it was quiet.
belfry remembers what it last said of each sentinel, so each is said once.

| Family | Types (examples) | From |
|---|---|---|
| **join** | `join.attempt`, `join.phase` (auth, assoc, handshake, dhcp, first_traffic, with timing and status), `join.failed`, `join.disconnected` (reason, after how long, phase, locally generated or not), `join.roamed`, `join.band_changed`. Built for a connect stance: `join.attempt` `{network, bssid, band}`; `join.phase` `{phase, ms, status}`; `join.failed` `{phase, reason, after_ms}`; `join.disconnected` `{bssid, reason, after_ms, phase, locally_generated}` | sentinel (R1, R4) |
| **link** | `link.up`, `link.down`, `link.speed_changed`, `link.vlan_changed`, `link.dhcp_changed`, `link.weak` (signal below threshold for a while) | sentinel (R4–R6) |
| **probe** | `probe.failing`, `probe.recovered` for gateway, dns, dot, http; `probe.stopped` `{probe, why}`, when a failing target is no longer probed; `probe.captive_portal` | sentinel (R3) |
| **check** | `check.ran`: a round of the probes wanted at once is over, on the interface it names. Its body's `why` is `asked` (a `check.now`) or `first` (a connect stance's first round, as soon as it joined) | sentinel |
| **port** | `port.bpdu_seen`, `port.topology_change`, `port.lldp_changed`, `port.second_dhcp`. Built, each when something starts rather than on every frame ([04](04-the-sentinel.md), "What port listen sends"): `port.bpdu_seen` and `port.topology_change` `{root, bridge, proto, from}`; `port.lldp_changed` `{chassis, port, name, port_desc, was_chassis, was_port, was_name}`; `port.second_dhcp` `{server, mac, first, offered}` | sentinel (R8) |
| **scan** (its own) | `scan.ran`: a scan asked for by `scan.now` is over, with how many `radios` it sent a scan of (0 where nothing can be scanned) | sentinel |
| **scan** | `scan.mixed_security`, `scan.overlap`, `scan.new_network` (a declared network not heard by a sentinel that should hear it is `drift.network`) | belfry, from the sentinel's scans (R7) |
| **log** | `log.firmware_error`, `log.driver_reset` (lines that matched a pattern marked as an event) | sentinel (R9) |
| **clock** | `clock.offset_high` | sentinel (R11) |
| **drift** | `drift.link`, `drift.network`, `drift.port`, `drift.vlan`, `drift.reachability`, `drift.probe` | belfry ([06](06-sites-and-declared-state.md)). Built: all six, each raised when a drift opens and again when it clears, with body `{item, field, declared, observed, state: "open" or "cleared", reason, version}`; a segmentation run's add `run`, the test run that found it |
| **sentinel** | `sentinel.silent` (2 min), `sentinel.offline` (5 min), `sentinel.back`, `sentinel.fallback` (reporting over the internet, not the tailnet), `sentinel.tailnet_back`, `sentinel.needs_update` | belfry |
| **sentinel** (its own) | `sentinel.updated`, `sentinel.update_rolled_back`, each with `{"from", "to"}` versions ([11](11-install-update-and-releases.md)) | sentinel, once, at the start after the update |
| **stance** | `stance.started`, `stance.ended`, `stance.reverted` (by timer, loss of belfry, or `unreachable` when a connect with `path: all` couldn't reach belfry), `stance.refused`. Built: each body has the stance's `id` and `stance`; `stance.started` adds `until`; `stance.ended` adds `why`, `finished` or `stopped` (and `error` when it couldn't go on); `stance.reverted` adds `why`, `timer`, `offline`, `unreachable` or `restarted` (the sentinel restarted while it ran); `stance.refused` adds `why`, in words | sentinel |
| **test** | `test.finished` with its summary. Built for a join loop: `{run, stopped, settings: [{name, joins, ok, failed_in, median_ms}]}`; belfry records it on the run, which is then finished | sentinel |

Events are stored for two years ([06](06-sites-and-declared-state.md)).
They are what Claude reads first ([08](08-claude-and-mcp.md)).

## From events to alerts

Most events are only history. An **alert** is an event (or a pattern of
events) that a person should hear about. Rules are per site, start from
defaults, and are edited by the site's admins:

| Default rule | Fires when | Clears when |
|---|---|---|
| Sentinel offline | `sentinel.offline` | `sentinel.back` |
| Join failure loop | 3 or more `join.failed` / post-handshake `join.disconnected` on one sentinel within 10 minutes | 30 minutes without one |
| Probe failing | a `probe.failing` episode lasts 5 minutes (gateway) or 10 minutes (DNS, DoT, HTTP) | `probe.recovered`, `probe.stopped` when the sentinel no longer probes it, or the sentinel no longer lists it as failing |
| Segmentation broken | `drift.reachability`: something reachable that must not be, or the reverse | the next segmentation run passes |
| Drift | any other `drift.*` that lasts 30 minutes | the drift clears |
| Wired link degraded | a `drift.link` on a wired link's speed (below the declared speed) or duplex | the drift clears |
| Port topology | `port.bpdu_seen` where none is declared, or `port.second_dhcp` | an admin acknowledges |
| Update rolled back | `sentinel.update_rolled_back` | an admin acknowledges |
| Stance didn't revert | an active stance still reported after its `until` plus 2 minutes | the sentinel reports passive |

- **One alert per episode.** An alert fires once, is updated (not repeated)
  while it lasts, and sends one more message when it **clears**.
- **Acknowledging** an alert (console, or by replying to the email's link)
  records who acknowledged it and stops reminders. It stays open until it
  clears.
- **Reminders**: an unacknowledged alert is sent again after 12 hours, at
  most twice. That is the one exception to "once" (R14).

### What belfry does now

Every rule in the table works: **sentinel offline**, **probe failing**,
**update rolled back**, **join failure loop**, **drift**, **wired link
degraded**, **segmentation broken**, **port topology** and **stance didn't
revert**. The join rule fires on joins a sentinel reports, which today
happen during a connect stance: a network that keeps refusing it raises
the alert. The drift rules fire only at a site with an approved declared
state ([06](06-sites-and-declared-state.md)).

- **Port topology**, as built: each `port.bpdu_seen` of the last day on an
  interface whose BPDUs the current declared state doesn't say are
  `expected` (including at a site that declares nothing yet), and each
  `port.second_dhcp`. Its summary says what was heard: "BPDUs arriving on
  eth0, where none are declared: root bridge 1000.02005e005301", or "a
  second DHCP server on eth0: 192.0.2.9 answered, after 192.0.2.1". It
  clears when an admin acknowledges it, and is raised **once for each
  interface and root bridge, or interface and DHCP server**: a sentinel
  says `port.bpdu_seen` again after it restarts, and an admin who
  acknowledged it has seen it. A new root bridge, or another server, is
  news. BPDUs that go on arriving where `none` is declared are also
  `drift.port`, which the drift rule reports while it lasts. Rule `port`,
  on by default.

- **Segmentation broken**, as built: a `drift.reachability` opened by a
  segmentation run raises it at once, without the drift rule's wait, and
  it is **urgent**, so it is mailed in quiet hours too: a firewall rule
  that doesn't hold is the one finding that can't wait for the morning.
  Its summary names the VLAN and the target: "segmentation broken: eth0
  vlan 30 → printer.example.org:631 must not reach is reachable
  (192.0.2.10:631), declared not reachable". It clears when a later run
  finds that target as declared, or when the declared state no longer
  names it. A `drift.vlan` (a VLAN that didn't come up, or came up on
  another subnet or gateway) is ordinary drift. Rule `segmentation`, on by
  default.

- **Stance didn't revert.** A reporting sentinel whose last batch still
  names an active stance 2 minutes after that stance's `until` opens an
  alert, episode `stance:<id>`: "still running connect, which was to end at
  … UTC". It clears once the sentinel reports that stance no more. A
  sentinel reverts by itself, so this means something on it is wrong; one
  that has gone offline is the offline rule's.

- **Drift.** A `drift.*` episode whose newest event opened it, for 30
  minutes, opens an alert; the drift's clearing event clears it. A wired
  link's speed or duplex is the **wired link degraded** rule's instead, and
  opens at once, since a link that renegotiated down stays down until
  someone looks. Each alert's summary says what differs: "drift: eth0 vlan
  is 20, declared 10", "wired link degraded: eth1 speed is 100 Mbit/s,
  declared 1000 Mbit/s". A drift open for more than a day keeps its alert
  until it clears.

- **When rules are checked.** belfry checks every rule once a minute, right
  after it decides which sentinels have gone silent or offline. It reads the
  state of things each time (each sentinel's health, the newest event of each
  probe and drift episode, the last day's rollbacks and failed joins) rather than
  following events as they arrive, because a sentinel's outbox can deliver an
  hour-old event after an outage. So an alert opens within about a minute of
  its rule being met, and the probe rule counts its minutes from the event's
  own time **up to when belfry last heard the sentinel**, not up to now. A
  sentinel whose link is poor goes quiet for minutes at a time, and the
  `probe.recovered` it has already made waits in its outbox; counted up to
  now, the failure would outlast its minutes only because belfry hadn't been
  told it was over. A sentinel that stays quiet is the offline rule's.
- **What is failing now.** Each batch lists the probe targets failing at that
  moment ([05](05-sentinel-protocol.md), "What is sent"). While a sentinel is
  reporting, that list decides: a probe alert whose episode isn't on it
  clears, and none opens for one that isn't, whatever its last event said. So
  an ending lost in a crash or a power cut leaves no alert behind. An episode
  on the list that began more than a day ago can still open an alert. With no
  list (a sentinel that just started, or an older one), or while a sentinel
  is silent or offline, only its events count, and an open alert stays.
- **Episodes.** An alert belongs to one rule, one sentinel and one episode:
  `sentinel` for offline, `probe:<iface>:<probe>:<target>` for a probe,
  `joins:<iface>` for joins, `update:<version>` for a rollback, and the
  drift's own `drift:<part>:<item>:<field>` for drift. Only one
  alert per rule, sentinel and episode is open at a time. A probe that
  recovers and then fails again opens a new alert. A probe that failed with
  no route at all names no interface (`probe::dns:192.0.2.53`); its alert
  also clears when that probe recovers, or stops, on any interface, which is how
  sentinels up to v0.2.0 reported it. A rollback alert opens
  once per version, ever.
- **States.** An alert is *open*, then *acknowledged* once a site admin
  presses Acknowledge, and *cleared* when its episode ends. Acknowledging
  twice changes nothing. An update rolled back clears on acknowledgement.
  When a sentinel is retired, its alerts clear.
- **Urgent.** An offline alert is urgent when no other sentinel at the site
  is reporting. Today "urgent" only marks the alert; it matters for quiet
  hours once mail is sent.
- **Rules per site.** A site starts with belfry's rules: every rule on;
  probes after 5 minutes (gateway) or 10 (the others); joins 3 within
  10 minutes, clearing after 30 quiet minutes; drift after 30 minutes. A
  site whose rules were saved before a rule existed gets that rule at
  belfry's default. A site admin can turn each
  rule off and change its minutes (each from 1 to 1440; failed joins from
  1 to 100) on the site's Alerts page, or go back to belfry's rules. Each
  change is audited as `alert_rule.update`, with the rules before and after.
  Turning a rule off stops it opening alerts. An alert already open still
  clears when its episode ends.
- **Where alerts show.** The Sites list counts each site's open alerts. The
  site page lists them, and its Alerts page lists every open alert plus
  those of the last 30 days. Claude reads them with the `alerts` tool, and
  in `list_sites` and `site_status` ([08](08-claude-and-mcp.md)).
- **Mail** is described under "Email, as built" below.
- **Noise** (from site A's first month, #79: one marginal Wi-Fi morning made
  43 alerts and about 80 messages):
  - *One cause, one alert.* While a sentinel's gateway probe is failing on
    an interface, its DNS, DoT, HTTP and NTP failures on that interface don't
    open alerts of their own: they fail because the gateway does. While a
    sentinel is silent or offline, none of its probes opens one; the offline
    rule speaks for it. Their events are kept as always, and a probe still
    failing once the gateway answers, or the sentinel is back, alerts then.
  - *Flap damping.* An alert that would open within 15 minutes of the same
    rule, sentinel and episode's alert clearing reopens that alert instead,
    and counts a flap. The console and the `alerts` tool show how many; the
    alert keeps its first opening time and anyone's acknowledgement.
  - The rule that a probe's failure counts only up to when belfry last
    heard the sentinel (above, "When rules are checked") keeps a recovery
    still in its outbox from opening an alert at all.

## Email

The only channel in the first version. Mail goes through the hosting
account's authenticated relay, as for sign-in codes.

- **Who**: each site's admins are subscribed by default and can opt out;
  viewers opt in. Subscriptions are per person and per site.
- **Proposals**: admins can also subscribe to a site's new proposals, one
  email per proposal with a link to it ([08](08-claude-and-mcp.md)). Off by
  default.
- **What**: a subject that says the site, the sentinel and what happened
  (*"site A · a-hall: Wi-Fi joins failing after the handshake"*); a body with
  when it started, the evidence (the last events, in the site's time zone), a
  link to the event in the console, and an *Acknowledge* link (signed, single
  use, valid for 7 days).
- **Quiet hours** per person (for example 22:00–07:00 in the site's time
  zone): alerts that fire during them wait until the end, except those
  marked urgent (sentinel offline at a site with no other sentinel, and
  segmentation broken).
- **Digest**: a person may choose a daily digest instead of immediate mail
  for non-urgent alerts.

Email bodies carry what the events say, which can include network names
heard over the air. Those are **data**: escaped, never rendered as links
([12](12-threat-model-and-privacy.md)).

### Email, as built

- **Who.** Each person chooses per site on their own page (`/me`). Without
  a choice, **owners and the site's admins are subscribed and viewers are
  not**. Owners count because they act as admins of every site, and a site's
  creator is an owner who holds no role there; otherwise nobody would hear
  of a new site's alerts. Disabled people, and people who can no longer see
  the site, get nothing. Whoever is subscribed when an alert is first seen
  hears about it to the end; subscribing later doesn't bring old alerts, and
  unsubscribing stops the rest.
- **When.** belfry checks for mail every minute, right after the alert
  rules, so an alert is mailed in the minute it opens. Each person gets:
  - one message when it opens;
  - a reminder 12 hours after the last message while nobody has
    acknowledged it, at most twice;
  - one message when it clears, once it has stayed cleared for 15 minutes:
    one that comes back within them is the same alert (above, "Noise"), so
    a flapping alert is one message when it opens and one when it settles,
    saying how many times it came back. An alert that opened and cleared
    before its first message waits the same way, then arrives as "Opened
    and cleared".
  An alert first seen more than a day after it opened (belfry was down) is
  not mailed.
- **Quiet hours.** Each person may set one span, such as 22:00 to 07:00,
  read in each site's own time zone. Mail that comes due inside it waits
  until it ends. Only an urgent alert's opening message and its reminders
  break through. An alert that opened and cleared inside the span arrives as
  one message, "Opened and cleared". Changing subscriptions or quiet hours
  is a person's own setting and is not written to a site's audit log.
- **What.** Plain text only. The subject is *"site A · a-hall: the gateway
  failing on eth0"*, with "Reminder:", "Cleared:", "Opened and cleared:" or
  "Urgent:" in front. The body gives the times in the site's time zone, the
  episode's latest five event types and times (not their bodies), a link to
  the site's Alerts page, a link to `/me`, and a note that the reported
  text is data. The summary carries what a sentinel reported (targets,
  interfaces, versions), so belfry takes its addresses apart (`http[:]//`,
  `www[.]`) before a mail client can make links of them.
- **The acknowledge link.** Each opening message and reminder sent to an
  owner or admin carries one; a viewer's doesn't. It is single use, works
  for 7 days, is bound to the person it was sent to, and is kept only as a
  hash. Opening it shows the alert and a button, and changes nothing, so a
  mail scanner that fetches it acknowledges nothing. Pressing the button
  acknowledges as that person, **without signing in**: the link is the
  credential, as an invitation's is. It is refused if the person has since
  stopped being an admin of the site, or has been disabled. The audit entry
  is `alert.acknowledge` with the reason "by the link in an alert's email".
  A link that is wrong, spent or expired gets one answer, which says to
  acknowledge in the console instead.
- **Later.** The daily digest, and a daily "all quiet" message, are not
  built.


**Proposal mail, as built.** An admin turns it on per site on their own
page (`/me`, *Proposal mail*); it is off unless they do, and only a
site's admins and owners are offered it. belfry's minute sweep mails each
new proposal once, to the admins subscribed when it first sees it, at
once (quiet hours don't hold it: a proposal waits only a day). The
message names the site, the sentinel and the proposed effect, gives the
reasoning, says whether approving needs a password or the authorised
statement, and links to the proposal's page, where it is decided. Its
text is Claude's, sent as plain text with what reads like a link taken
apart. A message that fails to send is not tried again, rather than risk
sending it twice.
## Open questions

- Are the default thresholds right? They should be tuned on the first real
  site and then fixed in the defaults. Site A's first month (#79) led to
  "Noise" above rather than longer minutes; whether the gateway's 5 and the
  others' 10 should change is still open, as is whether the 15-minute flap
  window should be a site's rule rather than belfry's.
- Is a daily "all quiet" mail useful, so silence isn't mistaken for health?
