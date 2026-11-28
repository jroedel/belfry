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
| **Networks heard** | The network names the site broadcasts, each with its security, whether fast roaming and PMF are offered, and on which bands; channels expected (or "auto") | scans (R7) |
| **Neighbours** | Network names that are known and fine to hear (the next house's), so they don't raise findings | scans |
| **Port** | Per wired sentinel interface: whether BPDUs are expected on it, the LLDP neighbour expected, the one DHCP server expected | port listen (R8) |
| **VLANs** | On a trunk: the VLAN ids, their names, and the subnet each should hand out | segmentation (R6, R13) |
| **Reachability** | Per VLAN: targets that **must** be reachable and that **must not** be (another VLAN's gateway, a named host, the internet, a port) | segmentation (R13) |
| **Probes** | Thresholds: what counts as slow or failing for gateway, DNS, DoT and HTTP at this site | probes (R3) |
| **Known devices** | MAC addresses the site declares as its own, such as the sentinels and access points' BSSIDs, which monitor mode leaves unhashed | monitor |

It is stored as JSON in Postgres, **versioned**: every approved change makes
a new version, and the audit log records who approved it and why. The
console shows it as a form and as a diff between versions.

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

- How long should a sentinel run before adoption is offered: a day, or a
  fixed number of scans and links?
- Should the declared state be exportable and importable as a file, for
  setting up a similar site, or kept for review in version control outside
  this repository?
- Do we need a "maintenance window" on a site, during which drift is
  recorded but not alerted?
