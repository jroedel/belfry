# 07 — Events and alerts

## Events

An event is anything discrete that happened. Sentinels send most of them;
belfry raises the rest (drift, silence, stance expiry). Every event has a
type, a time, a site, usually a sentinel and an interface, a JSON body, and,
where it applies, an **episode**: a key that groups an event with the events
that continue or end it ("DoT failing" … "DoT recovered").

**Episodes** are keyed, when belfry stores the event, by what the event is
about:
- `probe:<interface>:<probe>:<target>` for a probe's failing and recovered;
- `link:<interface>` for `link.*` and `join.*`;
- `sentinel` for silent, offline and back;
- `clock` for the clock.

Everything else stands alone. MCP's `events` shows each event's episode.

**Silent, offline and back.** Every minute belfry looks at when it last
heard each sentinel in use. Two minutes of quiet is `sentinel.silent`, five
is `sentinel.offline` (a sweep that missed the silent one says offline
alone), each with `last_seen` and `quiet_s` in its body. The first batch
afterwards is `sentinel.back`, with what it `was` and how long it was quiet.
belfry remembers what it last said of each sentinel, so each is said once.

| Family | Types (examples) | From |
|---|---|---|
| **join** | `join.attempt`, `join.phase` (auth, assoc, handshake, dhcp, first_traffic, with timing and status), `join.failed`, `join.disconnected` (reason, after how long, phase, locally generated or not), `join.roamed`, `join.band_changed` | sentinel (R1, R4) |
| **link** | `link.up`, `link.down`, `link.speed_changed`, `link.vlan_changed`, `link.dhcp_changed`, `link.weak` (signal below threshold for a while) | sentinel (R4–R6) |
| **probe** | `probe.failing`, `probe.recovered` for gateway, dns, dot, http; `probe.captive_portal` | sentinel (R3) |
| **port** | `port.bpdu_seen`, `port.topology_change`, `port.lldp_changed`, `port.second_dhcp` | sentinel (R8) |
| **scan** | `scan.mixed_security`, `scan.overlap`, `scan.new_network` (a declared network not heard is `drift.network`) | belfry, from the sentinel's scans (R7) |
| **log** | `log.firmware_error`, `log.driver_reset` (lines that matched a pattern marked as an event) | sentinel (R9) |
| **clock** | `clock.offset_high` | sentinel (R11) |
| **drift** | `drift.link`, `drift.network`, `drift.port`, `drift.vlan`, `drift.reachability`, `drift.probe` | belfry ([06](06-sites-and-declared-state.md)) |
| **sentinel** | `sentinel.silent` (2 min), `sentinel.offline` (5 min), `sentinel.back`, `sentinel.fallback` (reporting over the internet, not the tailnet), `sentinel.tailnet_back`, `sentinel.needs_update` | belfry |
| **sentinel** (its own) | `sentinel.updated`, `sentinel.update_rolled_back`, each with `{"from", "to"}` versions ([11](11-install-update-and-releases.md)) | sentinel, once, at the start after the update |
| **stance** | `stance.started`, `stance.ended`, `stance.reverted` (by timer, loss of belfry, or `unreachable` when a connect with `path: all` couldn't reach belfry), `stance.refused` | sentinel, belfry |
| **test** | `test.finished` with its summary | sentinel |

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
| Probe failing | a `probe.failing` episode lasts 5 minutes (gateway) or 10 minutes (DNS, DoT, HTTP) | `probe.recovered` |
| Segmentation broken | `drift.reachability`: something reachable that must not be, or the reverse | the next segmentation run passes |
| Drift | any other `drift.*` that lasts 30 minutes | the drift clears |
| Wired link degraded | `link.speed_changed` below the declared speed | back at the declared speed |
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

## Open questions

- Are the default thresholds right? They should be tuned on the first real
  site and then fixed in the defaults.
- Should acknowledgement by email link require being signed in? A signed
  single-use link is convenient; signing in is safer.
- Is a daily "all quiet" mail useful, so silence isn't mistaken for health?
