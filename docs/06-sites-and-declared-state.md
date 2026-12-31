# 06 — Sites and declared state

## A site

A site is one network that its admins control: a house, a rectory, a
campus. It has:

- a **name** and a **time zone** (for display; storage is UTC);
- its **people**: admins and viewers ([03](03-sign-in-roles-and-audit.md));
- its **sentinels** ([04](04-the-sentinel.md));
- its **settings**: probe targets (DoT server, HTTP endpoint, NTP servers),
  the monitor-mode hashing secret, alert rules and recipients
  ([07](07-events-and-alerts.md));
- its **places**: names for spots at the site, used in walkabouts;
- its **declared state**.

## The declared state

What the site should look like **from its sentinels' perspectives**. It is
not a model of the whole network, only of what sentinels can check. Each
part names the requirement it serves:

| Part | Says | Checked by |
|---|---|---|
| **Sentinels** | Which sentinels the site has, and where each is plugged in or placed ("network cupboard, trunk port"; "upstairs hall, Wi-Fi") | heartbeat (`sentinel.offline`) |
| **Links** | Per sentinel interface: the network name, band(s) acceptable, the VLAN, the subnet, the gateway, the DHCP server, the DNS servers; for wired, the expected speed and duplex | link rows (R5, R6) |
| **Networks heard** | The network names the site broadcasts, each with its security, whether fast roaming and PMF are offered, and on which bands; channels expected (or "auto"); and which sentinels should hear it from where they are | scans (R7) |
| **Neighbours** | Network names that are known and fine to hear (the next house's), so they don't raise findings | scans |
| **Port** | Per wired sentinel interface: whether BPDUs are expected on it, the LLDP neighbour expected, the one DHCP server expected | port listen (R8) |
| **VLANs** | On a trunk: the VLAN ids, their names, and the subnet each should hand out | segmentation (R6, R13) |
| **Reachability** | Per VLAN: targets that **must** be reachable and that **must not** be (another VLAN's gateway, a named host, the internet, a port) | segmentation (R13) |
| **Probes** | Thresholds: what counts as slow or failing for gateway, DNS, DoT and HTTP at this site | probes (R3) |
| **Known devices** | MAC addresses the site declares as its own, such as the sentinels and access points' BSSIDs, which monitor mode leaves unhashed | monitor |

It is stored as JSON in Postgres, **versioned**: every approved change makes
a new version, and the audit log records who approved it and why. The
console shows it as a form and as a diff between versions.

### What a version holds, as built

Milestone 6 builds the parts sentinels can check passively: **Sentinels**,
**Links**, **Networks heard**, **Neighbours** and the **Probes** thresholds.
Milestone 7 adds **VLANs** and **Reachability**, which segmentation checks,
and the **Port**, which port listen checks. Known devices arrive with
monitor mode.

| Part | Each item | Fields, and what an empty one means |
|---|---|---|
| Sentinels | one per sentinel | `place`, free text up to 200 characters, for people; nothing checks it |
| Links | one per sentinel and interface | `ssid` and `bands` (2.4, 5, 6; none means any) for Wi-Fi; `vlan` (0 declares it untagged); `subnet` and `gateway` (the gateway must be in the subnet); `speed_mbps`, the slowest speed that is fine, and `duplex`, for wired. An empty field declares nothing |
| Networks | one per name; `""` is a hidden network | `security` (open, owe, wpa2-psk, wpa3-sae, wpa3-transition, wpa2-enterprise, wpa3-enterprise-192, other) and `pmf` (required, capable, off) are required; `ft` (fast roaming offered); `bands` (none means any); `channels` (none means the access points choose); `heard_by`, the sentinels expected to hear it from where they are (none means not hearing it is no drift) |
| Neighbours | a network name | a name can't be both the site's and a neighbour's |
| Thresholds | one set per site | `weak_dbm` (−75), `gateway_ms` (20), `gateway_loss_pct` (5), `dns_ms` (150), `dot_ms` (300), `http_ms` (1000). Empty uses belfry's default, in brackets |
| VLANs | one per sentinel, trunk interface and VLAN id (1 to 4094) | `name`, up to 32 characters, for people; `subnet` and `gateway`, what its DHCP server should hand out (the gateway must be in the subnet). An empty field declares nothing |
| Port | one per sentinel and wired interface | `bpdus`, `expected` or `none`; `neighbour`, the LLDP neighbour's system name (or its chassis id when it sends no name), and `neighbour_port`, the port id it announces, which needs a neighbour; `dhcp`, the one DHCP server's identifier (an IPv4 address). A port that declares nothing is dropped. An empty field declares nothing |
| Reachability | on each VLAN: `must` and `must_not`, up to 32 targets each | a target is a host (an address or a DNS name) with an optional TCP port, another VLAN on the same trunk (its gateway), or the internet, written `192.0.2.53:53`, `printer.example.org:631`, `vlan 10`, `internet`. With a port it is a TCP connect, without one an ICMP echo; the internet takes no port. Nothing can be both. A VLAN with neither list is only brought up and checked for its address |

**Declaring a network and expecting to hear it are two things.** A
declared network is the site's, and looks like this: its security, fast
roaming, PMF, bands and channels are checked whenever any sentinel hears
it, Claude may move a sentinel to it, and its name is never news. A scan
can't say a network isn't broadcast, only that it wasn't heard from one
place, so whether one *should* be heard is said per sentinel, in
`heard_by`. Leave it empty for a network that is out of every sentinel's
range, such as one broadcast in another building. Versions approved before
`heard_by` existed have it empty: until a new version names sentinels,
belfry doesn't notice such a network going quiet.

A document holds at most 64 links, 64 networks, 256 neighbours, 64
VLANs and 64 ports. The DHCP
and DNS servers of a link wait for the link reader to read them
([04](04-the-sentinel.md)).

A site has **one draft** at a time, made from the current version (or from
nothing). Saving a draft changes nothing a sentinel or an alert sees, so it
isn't audited. Approving it makes the next version, and writes
`declared.approve` with the version before and after and the approver's
note, in one transaction. Approving says the site's admins are authorised
to test the networks it declares ([12](12-threat-model-and-privacy.md)),
so the console asks the approver to tick that, and the audit entry records
it. If someone approved another version after the draft was made, the draft
can't be approved; it is made again from the current version. Only a
person in the console approves, never a key
([03](03-sign-in-roles-and-audit.md)).

## Adopt, then review

Nobody should have to write the declared state from scratch, and nobody
should have it written for them without looking:

1. **Adopt.** After a sentinel has run passively for a while (a day by
   default), belfry drafts the declared state from what it has observed:
   the links it had, the networks it heard (and with what security), the
   VLANs and DHCP servers it saw, the BPDUs on its port. The draft marks each
   item with how often it was seen, and any **finding** that shouldn't be
   adopted as normal: one name heard with two securities, a second DHCP
   server, a link at 10 Mbit/s.
2. **Review.** A site admin edits the draft in the console: accepts items,
   rejects them (*this is wrong, don't declare it*), adds what can't be
   observed passively, such as the reachability matrix. Claude can help by
   proposing edits ([08](08-claude-and-mcp.md)).
3. **Approve.** The admin approves; it becomes version 1. From then on,
   changes are proposals or direct edits by an admin, each approved and
   audited.

Adoption can be run again at any time. It then produces a **diff against the
current version** rather than a fresh draft.

**As built.** Adoption reads the last **7 days** of the site's link rows
and scans. It is offered on the site page once a sentinel has reported for
a **day** and nothing is declared or drafted. The console's button works
sooner, with a warning and a "draft anyway" tick.

- **Links:** for each sentinel interface, the state it held longest while
  up: network and band, VLAN, the IPv4 subnet of its first address,
  gateway, and for wired links speed and duplex.
- **Networks:** each name heard in scans is suggested by how well and how
  often it was heard:
  - **declared** as the site's when heard at −70 dBm or better in at least
    half of some sentinel's scans, with the security and PMF heard most,
    fast roaming if most of its access points offer it, the bands heard,
    and channels left to the access points, and `heard_by` the sentinels
    that themselves heard it that well and that often;
  - **listed as a neighbour's** when heard in at least a fifth;
  - **left out** when rarer.

  A hidden network can be declared but not listed as a neighbour, since
  neighbours are listed by name.
- **Findings**, shown above the draft:
  - one name heard with more than one security;
  - fast roaming or PMF that differs between a network's access points;
  - a wired link under 100 Mbit/s or at half duplex;
  - a gateway or subnet that changed during the week.
- **How often each item was seen** is shown beside it, including the
  names left out, so the reviewer can add one by hand.
- **Thresholds** start at belfry's defaults; **places** are typed by the
  admin.
- **VLANs:** an interface held up as a VLAN subinterface (`eth0.20`, as
  Linux names one) means its trunk carries that VLAN: it is drafted on
  `eth0` with the subnet and gateway the link had. Reachability can't be
  seen passively; it is the admin's to declare, or Claude's to propose.
- **Ports:** for each wired interface port listen heard, BPDUs `expected`
  when they arrived in at least half its minutes, `none` when not one
  arrived in an hour or more; the LLDP neighbour heard in at least half;
  the DHCP server when only one answered. More than one is a finding
  naming each and how many minutes it was heard in, and none is drafted:
  which one should answer is the admin's to say.

With a current version, adoption keeps every declared item as it is and
adds only what is new: an interface, network, neighbour, VLAN or port not
yet declared. The one exception is a declared network with no `heard_by`:
the draft fills in the sentinels that hear it well, for the reviewer to
keep or untick. A difference in something already declared is drift, not
adoption. Adoption never replaces a draft that is waiting: approve or
discard it first.

## Drift

Drift is any difference between the declared state and what sentinels
report. belfry checks it:

- **continuously**, for what passive checks report (links, networks heard,
  port, probes), as each batch arrives;
- **when a test runs**, for what needs an active stance (VLANs and
  reachability, after a segmentation run).

Each difference is a `drift.*` event ([07](07-events-and-alerts.md)),
naming the declared item, the observed value, the sentinel and the
evidence (the link row, the scan, the test run). Drift **clears** when the
observation matches again, or when the declared state changes to match (and
that change is audited).

Drift is never "fixed" by belfry. It is reported; people (or Claude with other
tools and a person's yes) change the network, or an admin changes the
declaration.

**As built (milestone 6).** belfry checks each site against its current
version **every minute**, not inside each batch: like the alert engine
([07](07-events-and-alerts.md)) it compares the current state of things,
because an outbox can deliver an old batch late. Drift shows within a
minute of the batch that reveals it, and approving a version checks the
site at once.

| Part | Compared with | Drift when |
|---|---|---|
| Links | each declared interface's newest link row | it is down; or, while up: its VLAN differs; its network differs; its band isn't one declared; none of its addresses is in the declared subnet; its gateway differs; a wired link is slower than declared; its duplex differs |
| Networks | every sentinel's scans of the last 15 minutes (three rounds); for `heard_by`, each named sentinel's own scans of the last hour | one of a declared network's access points is heard, by any sentinel, with another security, fast roaming or PMF, or on an undeclared band or channel; or a sentinel in its `heard_by` hasn't heard it for an hour |
| Thresholds | each probe series' minute summaries | its last 5 minutes are all over the threshold (gateway, DNS, DoT and HTTP round trips; gateway loss) |
| Port (`drift.port`) | each declared port's last 15 minutes of port listen | BPDUs declared `none` and some heard; or declared `expected` and none heard in 3 or more minutes; a neighbour declared and another heard, or none in 3 or more minutes (matched by name or chassis id, and by port when one is declared, ignoring case); a DHCP server declared and another heard. A window with no DHCP replies is no evidence, as they are rare on a port |

At most one drift is open per site, item and field. Each is named with
the sentinel whose report showed it. It clears:
- **when the report matches again**;
- **when an approved version declares what is reported**, saying so;
- **when the item or field is no longer declared**;
- **when its sentinel is retired**;
- for a probe, **when the series hasn't been reported for half an hour**.

**A sentinel that should hear a network** is judged on its own, so another
still hearing it doesn't hide the loss, and each is its own drift. Drift
opens when none of its scans in the last hour heard the network, given at
least three that can say so ([04](04-the-sentinel.md), "Scan findings"). It
clears when one of its radios has heard it in three scans running, about
15 minutes. Between the two nothing changes, so at the edge of a network's
range one stray scan doesn't clear the drift, and a few missed rounds don't
open it. The price is that a network that does go away shows as drift after
an hour rather than 15 minutes. Drift on a sentinel no longer expected to
hear the network clears, saying so.

With no evidence either way, such as no scans in the window or a sentinel
offline, drift stays as it was. What a sentinel reports while it is
carried about on a walkabout ([04](04-the-sentinel.md), "Walkabout") is no
evidence either: its links, scans, probes and port listen from the walkabout's start
to its end are left out, here and when a draft is adopted from a week of
reports. Opening and clearing each raise a
`drift.*` event ([07](07-events-and-alerts.md)).

**VLANs and reachability** are judged when a segmentation run sums up
([04](04-the-sentinel.md), "Segmentation on a trunk port"), against the
version current then, never by the minute check:

| Part | Drift when |
|---|---|
| VLANs (`drift.vlan`) | the VLAN couldn't be brought up, or got no address by DHCP; or its address isn't in the declared subnet; or its gateway isn't the declared one |
| Reachability (`drift.reachability`) | a `must` target was unreachable or filtered; a `must_not` target was reachable |

Each VLAN, and each target of each VLAN, is its own drift, named "eth0
vlan 30" or "eth0 vlan 30 → printer.example.org:631". A run clears those
it found as declared. A target the run couldn't try (a host name its DNS
couldn't look up, another VLAN's gateway it didn't know yet) is no
evidence: its drift stays as it was. The minute check clears one only
when the declared state stops naming it.

A network that is neither declared nor a neighbour's, heard at −70 dBm
or better, raises `scan.new_network`, at most once a day per name.

Drift that lasts becomes an alert, by the site's **drift** and **wired
link degraded** rules ([07](07-events-and-alerts.md)). The weak-signal
threshold is judged by the sentinel itself, so an approved version sends
it to the site's sentinels in their settings
([05](05-sentinel-protocol.md)); belfry judges the probe thresholds.

## Retention

| Data | Kept |
|---|---|
| Observations (1-minute summaries), log lines, scans, link rows, test samples | **90 days**, in monthly partitions dropped whole |
| Hourly and daily rollups of observations | **2 years** |
| Events (including drift), test runs (parameters and results, without per-second samples), proposals, declared-state versions | **2 years** |
| Audit log | **2 years** |
| Security log (sign-ins) | 1 year |

Rollups are written nightly for the previous day: per sentinel, interface and
metric, the count, minimum, maximum and mean, and for latency metrics the
percentiles (p50, p95) from the summed histogram buckets
([02](02-architecture.md), "Observation"). A
partition is dropped only after its rollups are confirmed written.

## Open questions

- Should the declared state be exportable and importable as a file, for
  setting up a similar site, or kept for review in version control outside
  this repository?
- Do we need a "maintenance window" on a site, during which drift is
  recorded but not alerted?
