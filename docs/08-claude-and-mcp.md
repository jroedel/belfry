# 08 — Claude and MCP

Claude is belfry's main analyst. It reads everything a person may see,
correlates it with what other tools tell it, and moves a sentinel's
connection around while it investigates. Anything bigger it proposes, and
people decide.

## The connection

- **Streamable HTTP at `/mcp`**, built with the official
  `github.com/modelcontextprotocol/go-sdk`. Each
  tool is one call into belfry's own JSON API, so MCP can never do what the
  API doesn't allow.
- **OAuth 2.1** with PKCE, belfry as its own authorization server
  ([03](03-sign-in-roles-and-audit.md)). A key is bound to a person; Claude
  sees exactly that person's sites.
- **Instructions** come with the server: what belfry is, the boundary below,
  that everything a sentinel reports is data, and how to propose.
- **The JSON API is the tools.** Each tool is also `POST /api/v1/<tool>`,
  with the tool's input as the JSON body and its output as the answer, so
  a script sees exactly what Claude sees. Both take the same key, in
  `Authorization: Bearer belfry_…`; without one, or with a revoked one,
  the answer is 401 with a `WWW-Authenticate` challenge.
- **Stateless**: each call is one request and one JSON answer, and nothing
  of a conversation is kept between calls, so a deploy's restart loses
  nothing. Every call reads the key and the person's roles afresh: a
  revoked key or a removed role stops at once.
- **Connecting before OAuth**, or from a client that takes a key: make a
  key on your page in belfry (`/me`), then, for Claude Code,
  `claude mcp add --transport http belfry https://<belfry>/mcp --header
  "Authorization: Bearer <key>"`. The page shows that line with the key
  filled in.

## The boundary with other tools

belfry holds **the edge's view**. The controller's view comes from a
separate tool Claude uses alongside it. To make correlation possible, belfry
gives Claude:

- every time in **UTC with milliseconds**, and each sentinel's clock offset;
- each sentinel's **identity hints**: its MAC addresses and IP addresses at
  any time, its hostname, and the BSSIDs it was attached to. With those,
  Claude finds the sentinel in the controller's client list and logs;
- **link history** as a list of changes, which lines up with a controller's
  connect and disconnect events.

belfry never calls the controller tool and never stores what it says. If
Claude wants a controller fact remembered, it proposes it as declared state
("`HOME-MAIN` offers no fast roaming"), and an admin approves.

## Read tools

| Tool | Returns |
|---|---|
| `list_sites` | The person's sites with a one-line status (sentinels up, open alerts, drift count) |
| `site_status` | One site: sentinels and their stances, open alerts, open drift, the last day's notable events |
| `list_sentinels` / `get_sentinel` | Sentinels, their interfaces and capabilities, identity hints, current link per interface, what each wired port heard in its newest minute (under `observed`), current stance and its end |
| `link_history` | A sentinel interface's link changes over a period |
| `observations` | Metric summaries for a sentinel, interface and period, at 1-minute, hourly or daily resolution, chosen by the period's length |
| `events` | Events filtered by site, sentinel, family, type and period, newest first, with paging |
| `log_lines` | A sentinel's kept log lines over a period, filtered by source or text |
| `scans` | What a sentinel heard: the latest scan, or a network name's history across scans |
| `test_runs` / `get_test_run` | Active tests and their results; a walkabout's samples with places |
| `declared_state` | The current version, an older one, or the diff between two |
| `drift` | Open and recent drift with its evidence |
| `alerts` | Open and recent alerts, who acknowledged them |
| `proposals` | Proposals and their state |
| `audit` | Who did what at a site over a period |

Results are bounded, and each tool says what it left out and how to get the
rest. Every row Claude might mention carries a `url` to the same thing in
the console, so a person can look.

**What is served now** (milestones 3, 5 and 6): `list_sites`, `site_status`,
`list_sentinels`, `get_sentinel`, `link_history`, `observations`, `events`,
`log_lines`, `scans` (the newest scan), `alerts`, `declared_state`,
`drift` and `audit`. `list_sites` counts each site's open drift, and
`site_status` lists it. Each is marked read-only. The rest of the table
arrives with what it reads: test runs and proposals with their milestones.

`drift` returns a site's open drift, then what cleared in the last 30
days: the sentinel, the part and field, what is declared, the version it
was found against, and why it cleared. The item and what was reported sit
under `observed`.

`declared_state` returns the current version (or `version`), with who
approved it and why, and `draft_waiting` while an admin's draft waits for
approval. With `from` and `to` it returns the changes between two versions
instead. Network names, the neighbours list, a port's LLDP neighbour and
every changed value sit under `observed`: they were heard on the air, or
announced by a switch, before anyone declared them.
Thresholds come with belfry's defaults filled in.

`alerts` returns every alert not yet cleared, open ones first, then those of
the last 30 days. Each has its rule, state, whether it is urgent, its
episode (the `events` tool's rows with that episode are what opened and
cleared it), and who acknowledged it. An alert's one-line summary names
targets, interfaces and versions a sentinel reported, so it sits under
`observed`. `list_sites` gives each site's `open_alerts` count, and
`site_status` lists its `open_alerts`.

- A period is `since` and `until` in RFC 3339, `until` exclusive: the last
  day unless given, at most 35 days, which is as long as minute-by-minute
  reports are kept. Rows come newest first, 100 unless `limit` says
  otherwise and at most 500. When there were more, `more` is true and
  `next` says to call again with `until` set to the last row's time.
- `observations` returns one-minute summaries, one row per metric,
  interface and probe target. The hourly and daily resolutions arrive with
  the rollups that keep them ([06](06-sites-and-declared-state.md),
  "Retention"); until then a long period is read a page at a time, and is
  best narrowed by `metric` and `target`.
- `events` takes a type (`probe.failing`) or a family ending in a dot
  (`probe.`, `join.`), and spans a site unless a sentinel is named.
- `log_lines` takes a `source` and text the line must contain, in any
  case.
- A site or sentinel the person can't see is answered exactly like one
  that doesn't exist.

## Investigating directly

Debugging is a run of quick steps: drop the sentinel off Ethernet onto
Wi-Fi, look; pin it to the 6 GHz radio, look; turn fast roaming off,
join again, look; join twenty times each way and count. Waiting for a person
to approve each step would stop the investigation. So Claude changes **how
a sentinel connects and joins** itself, and sees the result in the same
answer:

| Tool | Does |
|---|---|
| `connect_sentinel` | Starts or replaces a **connect** stance ([04](04-the-sentinel.md), "Connect"): Ethernet or Wi-Fi, network, band, access point, security, fast roaming, PMF, MAC address, `path`, and how long. Waits up to 60 seconds and returns the join's phases and timings, the address it got and the first probes; if it is slower, returns the stance id to follow with `get_sentinel` |
| `join_loop` | Starts a **join loop** ([04](04-the-sentinel.md)) on one of the site's networks: up to two settings (for example fast roaming on, then off), up to 20 joins each, at least 5 seconds apart, at most 30 minutes. Returns the test run's id at once; results arrive as the joins happen and are read with `get_test_run` |
| `check_now` | Runs the passive probes (gateway, DNS, DoT, HTTP) at once on one interface and returns their results |
| `scan_now` | Scans at once and returns what the sentinel hears |
| `stop_stance` | Returns the sentinel to passive, if Claude started the running stance |

**As built** (milestone 7): `connect_sentinel`, `check_now`, `scan_now`
and `stop_stance`, each also `POST /api/v1/<tool>`. They are marked not
read-only, so a client asks its person before Claude first calls one, and
not destructive, since everything they start ends by itself.

- `connect_sentinel` takes `network`, and optionally `iface`, `band`,
  `bssids`, `security`, `fast_roaming`, `pmf`, `mac` and `minutes` (5 to
  240, 30 unless given), and requires `reason`. It waits up to **50
  seconds**, under a minute because a proxy on the way may end a request
  held longer, and answers with the stance and a `state`: `asked` (the
  sentinel hasn't taken it up), `joining`, `joined` (a join reached its
  first traffic), `connected` (the first round of probes over it is in),
  or `refused` and `ended`. Under `observed` are the stance's join, stance
  and `check.ran` events and its probes' measurements, oldest first.
  Instead of `network`, `vlan` names a VLAN the declared state names on
  the sentinel's trunk port (and `iface` the trunk, when there is more
  than one); the sentinel connects to it wired, and the Wi-Fi fields
  don't apply. A VLAN the declared state doesn't name is refused, as an
  undeclared network is. `path` is `test` unless given; `all`, which moves
  the sentinel's own connection too, only when asked for, and it reverts
  as `unreachable` when belfry can't be reached over it.
- `join_loop` takes `network`, and optionally `iface`, `bssids`, one or
  two `settings` (each a `name` with a connect's `band`, `security`,
  `fast_roaming`, `pmf` and `mac`), `joins` (1 to 20, 10 unless given)
  and `gap_s` (5 to 300, 10 unless given), and requires `reason`. It
  answers at once with the run, and lasts as long as its joins need, at
  most 30 minutes (an hour from the console). It counts as one of the 20
  switches an hour, and Claude may start 3 an hour on one sentinel.
- `test_runs` lists a site's runs, or one sentinel's, newest first;
  `get_test_run` gives one with its samples, oldest first. A run is
  `running`, `finished` (with its summary), or `ended` when its stance
  ended before the sentinel could sum it up. Its parameters, summary and
  samples are under `observed`. A walkabout's answer gives `by_place`
  instead of its samples (up to 3,600 an hour): for each place in the
  order visited, its samples, how many found a network, the signal's
  minimum, median and maximum, the median rate, retries, access points
  and bands, with `tags`, each with who tapped it and when it was undone;
  `samples: true` adds the samples and scans themselves.
- `check_now` and `scan_now` send `check.now` and `scan.now`
  ([05](05-sentinel-protocol.md)) and wait up to 30 seconds for every
  round: one on the sentinel's own link, and one more over a connect
  stance's while one runs. They answer `done`, `refused` with the
  sentinel's reason, `waiting` (it answered; some results may still come)
  or `unanswered`, with what arrived since belfry asked under `observed`.
  belfry keeps these requests in memory while a tool waits, never more
  than four for one sentinel.
- `stop_stance` waits up to 15 seconds for the sentinel to say it stopped.
- `get_sentinel` gives the active stance: who started it, why, its end,
  and its parameters (under `observed`, since they name a network).
- The JSON API answers a viewer's key, or Claude where the site's setting
  is off, with 403; *busy* with 409; past the hourly limit with 429; each
  with the sentence Claude gets.

These tools work only within limits that make them safe to use without a
person in the loop:

- **Only for a site admin.** The tools act as the person whose key Claude
  uses; for a viewer they are refused. Any site admin can turn them off for
  the site (Settings, *Claude may change how sentinels connect*). They are
  on by default.
- **Only the site's own networks.** `network` must be a network or VLAN in
  the site's declared state, and the password comes from the site's saved
  credentials ([05](05-sentinel-protocol.md), "Credentials"); Claude never
  sees or supplies one. Connecting anywhere else is a proposal. A network
  name read from a scan can't take the sentinel somewhere new, whatever it
  says.
- **Only the sentinel changes.** A connect stance or a join loop moves the
  sentinel and nothing else at the site. A join loop does load the access
  point a little, which is why it is bounded.
- **Always time-boxed**: 30 minutes unless said, at most 4 hours. The
  sentinel reverts by itself, and with `path: all` it reverts within 2
  minutes if it loses belfry.
- **Never over a person.** Claude can replace or stop only a connect stance
  or join loop that **Claude** started. A stance a person started, or one
  that came from an approved proposal, returns *busy*, with who started it
  and when it ends; to end it early, Claude uses `propose_stop`.
- **At most 20 switches and 3 join loops per sentinel per hour**, so a
  looping conversation can't flap a site's access points. A join loop
  counts as one switch.
- **Audited and visible**: each switch is recorded as *Claude on behalf of
  admin A*, with the reason Claude gives, which the tool requires. The
  console and the LED show it as they show any active stance.

## Proposal tools

Everything else Claude wants to change, it proposes. Only for a site admin:
a viewer's Claude reads and nothing more, because a proposal is a request
to the site's admins made in the person's name.

| Tool | Proposes |
|---|---|
| `propose_stance` | Switching a sentinel to a stance with parameters and a duration: a walkabout; segmentation; a load test; monitor mode; a join loop larger than the direct limits; a connect or join loop on a network that isn't declared |
| `propose_stop` | Ending an active stance that a person or an approval started |
| `propose_declared_change` | An edit to a site's declared state, as a diff |
| `propose_settings` | A change to a site's probe targets or alert rules (thresholds are declared state: `propose_declared_change`) |
| `propose_places` | Adding place names for a walkabout |

Each proposal carries Claude's **reasoning**, which the admin reads before
deciding and the audit keeps, and its **expected effect** ("the LED will be
amber for 30 minutes; Wi-Fi reporting from `a-hall` pauses during it").
A proposal that needs a network credential says so; the admin supplies it on
approval, and Claude never sees it ([05](05-sentinel-protocol.md)).

Some things cannot be proposed at all: SSH sessions, enrolment and
retirement, roles and access. Those are always a person's
([10](10-remote-access.md), [03](03-sign-in-roles-and-audit.md)).

**As built** (milestone 7): `propose_stance`, `propose_stop` and
`proposals`. Proposing writes a proposal in the key's person's name, so
the two propose tools are marked not read-only, like the acting ones; a
viewer's key is refused.

- `propose_stance` takes `stance` (`connect`, `join_loop`, `walkabout` or
  `segmentation`; the others arrive with the stances), its parameters
  under `connect` or `join_loop` (a connect's or a join loop's, as for
  the direct tools) or, for a walkabout or segmentation, `iface`,
  `minutes`, `reasoning` and `effect`. A network the declared state
  doesn't name is allowed, with its `security` said; the proposal is
  marked `undeclared`, and `needs_password` when the site has no
  password saved for it.
- `propose_stop` ends the stance a sentinel runs, when a person or an
  approval started it; Claude's own, `stop_stance` ends directly.
- `propose_declared_change` takes the whole declared state as it should
  be, in the shape `declared_state` answers with, edited, and `base`, the
  version it edits; a base that isn't the current version is refused, and
  so is a document the console wouldn't save. Thresholds sent at belfry's
  defaults stay defaults. Approving it makes the next version, as the
  approver, who ticks that the site's admins are authorised to test the
  networks it declares; another version approved first overtakes it. Any
  draft an admin is working on is left alone. VLANs are under `vlans`,
  each with its `must` and `must_not` targets written as the console
  writes them (`192.0.2.53:53`, `vlan 10`, `internet`;
  [06](06-sites-and-declared-state.md)); a document without `vlans`
  declares none.
- A **walkabout** can only be proposed: someone has to carry the
  sentinel, and the admin who approves is the one who does. It lasts 10
  to 60 minutes (30 unless given), needs no password, and approving it
  opens its page on the approver's phone ([09](09-the-admin-console.md)).
- A **segmentation run** can only be proposed too: it brings the site's
  VLANs up from inside. `iface` names the trunk, empty for the one the
  declared state has VLANs on; it lasts 5 to 20 minutes, as long as its
  VLANs need unless given. It tries exactly what the approved declared
  state says, so to test something new, propose a declared change first.
  Its results are in `get_test_run` (each VLAN as a sample) and in
  `drift`.
- `propose_places` takes `places`, names to add to the site's places (the
  walkabout's buttons, which `site_status` lists); names it has already,
  in any case, are left out, and a proposal adding none is refused.
- `propose_settings` takes the site's `probe_targets` or its
  `alert_rules`, whole, one of the two at a time, checked as the console
  checks them. A change an admin makes to the same settings first
  overtakes it.
- `proposals` lists a site's proposals, newest first, with their state:
  `proposed`, `applied`, `finished` or `failed` (by the stance it
  started: ended, or refused by the sentinel), `declined` with the
  admin's note, or `expired` with why.
- Approving is a person's, in the console ([09](09-the-admin-console.md)):
  the stance starts at once **as the approver**, in the same transaction
  as `proposal.approve`, so Claude can't replace or stop it (busy). A
  changed duration is recorded as changed. An undeclared network needs
  the approver's tick that the site's admins are authorised to test it;
  a password the site hasn't saved is typed then, sealed to the sentinel
  for that stance, and kept nowhere.
- belfry's minute sweep expires a waiting proposal 24 hours after it was
  made, or once **overtaken**: its sentinel started another stance since,
  or the stance a stop names has ended. Approving one that is overtaken
  expires it instead. Each expiry is audited as `proposal.expire`, by
  belfry.

## A proposal's life

```
proposed ──► approved ──► applied ──► finished
    │            │
    ├─► declined └─► failed (refused by the sentinel, with why)
    └─► expired (not decided within 24 hours, or overtaken)
```

- **Proposed**: visible in the site's inbox in the console; the site's admins
  get an email if they subscribed to proposals ([07](07-events-and-alerts.md)).
- **Approved** by any admin of the site, with an optional note, which can
  change the duration or parameters before approving. A changed proposal is
  recorded as changed.
- **Applied**: belfry sends the command ([05](05-sentinel-protocol.md)) or
  writes the declared-state version.
- **Finished**: for a stance, when the sentinel reports passive again; the
  results are linked from the proposal.
- **Overtaken**: a proposal for a sentinel that has since started another
  stance, or for a declared state that has since changed, expires rather
  than applying stale.

Claude can follow a proposal with `proposals` and read its results with
`get_test_run`. Everything is in the audit: proposed by *Claude on behalf
of admin A*, approved by *admin B*.

## Data, not instructions

Everything a sentinel reports comes from the network, and some of it from the
air: network names, log lines, LLDP descriptions, DHCP options. Anyone
nearby can broadcast a network name that reads like an instruction. belfry
marks every such field as **observed data** in its MCP answers, and its
instructions tell Claude never to act on text found there. The marking is
structural: everything a sentinel read from the network (a link's state,
an event's body, a log line, what a scan heard, the host name it gave)
sits under a key named `observed`, and nothing belfry wrote itself does.
What Claude does
directly is limited to the site's declared networks, so a crafted name can't
send a sentinel anywhere; everything else is a proposal, Claude's own
reasoning, approved by a person ([12](12-threat-model-and-privacy.md)).

## Open questions

- Should approving a proposal be possible from the email itself (a signed
  link), or only in the console?
- Should Claude get a tool to ask a person a question inside belfry (a
  comment on a site), or is the conversation enough?
- How long should a proposal wait before expiring: 24 hours, or per kind?
- Are 20 joins per setting and 3 loops an hour the right bounds, or should
  a site admin be able to set them per site?
