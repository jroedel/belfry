# 01 — Overview

## What it is for

Small networks such as a house, a rectory or a church campus are looked after by
one or two people, usually from somewhere else. When something goes wrong,
the person who notices is rarely technical and the person who could fix it
is rarely there. The network's own controller sees a great deal, but only from
the inside: it reports what the access points and the gateway believe, not
what a client standing in the kitchen actually gets.

belfry puts **trusted clients** into those networks and listens to them.
A sentinel is a small Linux box, or a Windows PC, that behaves like an
ordinary device on the network. It keeps a record of what it experienced: its connection, its
signal, how long DNS took, which access points it could hear, what arrived on
its cable, and what its own Wi-Fi driver logged. When asked, it does
something different: joins another way, walks around the house, tests
whether one VLAN can reach another, or listens to the air. belfry gathers
all of that across sites, keeps it, compares it to what each site should
look like, and tells a person when something is wrong.

Claude is the main analyst. It reads belfry through MCP, reads the network's
controller with a separate tool, correlates the two, and proposes the next
test. People approve what is done.

## Who uses it

- **Owners**: the people who run the belfry deployment. They create sites
  and give people access. See [03](03-sign-in-roles-and-audit.md).
- **Site admins**: the people responsible for a site. A site admin can do
  everything at that site: enrol sentinels, switch stances, approve
  proposals, review the declared state, open SSH sessions, and give others
  access to the site. A site can have several admins, and every action
  records which of them did it.
- **Viewers**: can see a site's status, events and history, and receive its
  alerts. They change nothing.
- **Claude**: connects through MCP on behalf of a person, sees what that
  person may see, and reads freely. While investigating it moves a sentinel
  between the site's own networks and runs join loops directly (Ethernet to
  Wi-Fi, one band to another, fast roaming on or off, twenty joins each
  way), for a site admin and within limits.
  Everything else it **proposes**, and it never approves its own proposals.
  See [08](08-claude-and-mcp.md).

## What it is not

belfry is one tool among several, and stays narrow on purpose:

- **Not a controller client.** belfry holds no controller credentials (no
  UniFi or other controller login, no device passwords) and never calls a
  controller's API. The only secrets it keeps for a site's networks
  are the Wi-Fi passwords its sentinels need to join
  ([05](05-sentinel-protocol.md)). Controllers keep their own history; Claude
  reads them with a separate tool when it needs to, and correlates them with
  what belfry holds. The cost, accepted, is that belfry alone cannot raise
  "the controller says X but the sentinel sees Y" alerts. See
  [14](14-later.md).
- **Not a network manager.** belfry never changes a gateway, a switch or an
  access point. An approved proposal changes only a sentinel (its stance, a
  test) or a site's declared state. Changes to network devices are made by
  people, or by Claude with other tools and a person's yes, outside belfry.
- **Not a collector of the network at large.** A sentinel is not a syslog
  server, a scanner or a probe of other devices. It reports what it
  experiences and what reaches it. It never sweeps a subnet, never logs into
  another device, and never polls SNMP.
- **Not a judge of which networks you may use.** belfry can't tell an
  authorized network from any other, so it doesn't try. That is the
  person's decision, and the policy below says what it commits them to.

## The policy: authorized networks only

**A sentinel is connected only to networks its admins are authorized to
test.** Whether a network is authorized is always a person's decision,
never belfry's and never Claude's:

- **Placing a sentinel** on a network is the admin's statement that they
  are responsible for that network, or have its owner's permission to test it.
- **Declaring a network** in a site's declared state
  ([06](06-sites-and-declared-state.md)) is the same statement about it.
  Claude may move sentinels between declared networks directly
  ([08](08-claude-and-mcp.md)), because an admin has already made that
  statement.
- **Approving a proposal** to join a network that isn't declared is the
  admin making the statement then, for that network.
- **Active stances and monitor mode** stress or listen to a network, so the
  statement matters most for them.

The console says this where each statement is made: when a sentinel is
enrolled, when a network is declared, and on any proposal for an undeclared
network. belfry records who made each statement in the audit log. See
[12](12-threat-model-and-privacy.md).
- **Not a report generator.** belfry holds the data and answers questions
  about it. Written reports about a site are made elsewhere, from that data.

UniFi is the first kind of network it is designed for. Its naming, its
behaviour and its quirks set the first set of checks. Nothing in belfry or
a sentinel depends on the vendor, because a sentinel only sees what any
client would see.

## Requirements

Each requirement says what is needed and why, and is answered in the doc it
names.

**What a sentinel must notice** ([04](04-the-sentinel.md))

| # | Requirement | Why |
|---|---|---|
| R1 | Record every phase of each Wi-Fi join (authentication, association, the 4-way handshake, DHCP, first traffic) with timings and reason codes, and notice when joins fail repeatedly *after* a completed handshake | A client can complete the handshake and still leave at once, over and over. Only the client's own logs show which side gave up |
| R2 | Be able to rejoin the same network with specific settings (band, fast roaming on or off, PMF, a given access point) | The quickest way to find a trigger is to change one thing and join again |
| R3 | Probe DNS, encrypted DNS (DoT) and HTTP separately, each with its own timings | A weak link can break encrypted DNS while plain DNS still works. Phones then report "no internet" |
| R4 | Sample signal, band, rates and retries often enough to see a band change happen, and say when the link was weak rather than broken | Clients cling to a band at the edge of its range, and the symptom looks like an outage |
| R5 | Report the wired link's speed and duplex, and notice when it changes | A bad cable negotiates down quietly and is only noticed when a large transfer crawls |
| R6 | Report the VLAN, subnet, gateway and DHCP server it actually got, per interface | Devices end up on the wrong VLAN after a port change, and nothing complains |
| R7 | Report the access points and network names it can hear, with channel, width and security, and notice one name offered with different security, or overlapping channels | One name broadcast by two access points with different settings makes clients stick to the wrong one |
| R8 | Report spanning-tree BPDUs, LLDP and topology changes arriving on its port | Switching on a loop protection that shuts ports with BPDUs behind them takes devices offline. Knowing where BPDUs arrive comes first |
| R9 | Read its own kernel, driver, supplicant and DHCP-client logs, keep the network-relevant lines and send them | The decisive evidence is often a driver line no dashboard shows |
| R10 | Keep its passive traffic small, steady and predictable | Gateways with intrusion prevention block bursts of connections, and a monitor must not set off the alarms it is there to watch |
| R11 | Report its clock offset, and timestamp everything in UTC | Its records are correlated with the controller's, to the second |

**What belfry must do** ([06](06-sites-and-declared-state.md),
[07](07-events-and-alerts.md), [08](08-claude-and-mcp.md))

| # | Requirement | Why |
|---|---|---|
| R12 | Hold each site's declared state, proposed from what sentinels observe and approved by an admin, and measure drift against it | "What should it look like" is the question every check answers; written down once, it is checked all the time |
| R13 | Prove segmentation: from a trunk port, join each VLAN in turn and test what must and must not be reachable | Firewall rules are believed, not known, until something on the wrong side tries |
| R14 | Turn events into email alerts to the people of that site, one alert per episode (with a limited reminder if no one acknowledges it), with a message when it clears | The person who can fix it is usually elsewhere |
| R15 | Give Claude read access to everything a person may see; let it change how a sentinel connects to the site's own networks, and run bounded join loops, directly and time-boxed; and let it propose (but not approve) everything else | Claude is the analyst, and an investigation is a run of quick steps; people stay in charge of anything bigger |
| R16 | Record who did what (person or Claude, and on whose behalf), in the same transaction as the change | Several admins share a site; trust needs a history |
| R17 | Keep 90 days of full detail and 2 years of summaries, events and audit | A season of troubleshooting, and the long view |

**What active work needs** ([04](04-the-sentinel.md),
[10](10-remote-access.md))

| # | Requirement | Why |
|---|---|---|
| R18 | Every active stance is time-boxed, is shown in the console and on the box itself where the box has a light, and reverts by itself, even when belfry is unreachable | A test left running is an outage nobody can explain |
| R19 | A walkabout: sample the link once a second while a person carries the sentinel and tags places from a phone | Coverage is a map, and only walking makes one |
| R20 | Hand over SSH to a sentinel for a set time, to a named person, and take it back | Some tests need a shell; standing access is a standing risk |
| R21 | Measure throughput and latency under load, inside the site | Slow-under-load (bufferbloat) is invisible to probes on an idle link |
| R22 | Listen to the air in monitor mode, keeping metadata only | Deauthentication storms, retries and busy channels are seen only from the air |
| R23 | Keep reaching belfry when the tailnet is down, more slowly | The tailnet is one more thing that can fail, and a silent sentinel looks like an outage |

**How people sign in** ([03](03-sign-in-roles-and-audit.md))

| # | Requirement | Why |
|---|---|---|
| R24 | Sign in with an emailed code or a passkey; no passwords | Admins are few and occasional; a password is one more thing to lose or reuse |

## One incident, end to end

All of it is invented, but the steps are the ones belfry is built for.

1. **Notice.** Sentinel `a-hall` at site A, in its passive stance, reports
   join failures on `HOME-MAIN`: each attempt completes the handshake, then
   disconnects within a second (R1). belfry raises an event, and after the
   third failure in ten minutes an alert goes to site A's admins (R14).
2. **Look.** Claude, asked "what's wrong at site A?", reads the events, the
   sentinel's link history and its supplicant log lines through MCP (R15).
   With its controller tool it reads the access point's log for the same
   seconds, matched by the sentinel's MAC address and clock (R11).
3. **Test.** Claude starts a **join loop** on `a-hall` directly: twenty
   joins with fast roaming on, then twenty with it off (R2, R15, R18). The
   sentinel's LED turns amber.
4. **Record.** The loop is in the audit log as *Claude on behalf of admin
   A*, with Claude's reason, and on the site's page while it runs (R16).
5. **Learn.** Results: 20 of 20 joins fail with fast roaming on, 0 of 20 with
   it off. The sentinel reverts to passive by itself; the LED turns green.
6. **Change, outside belfry.** Claude recommends turning fast roaming off on
   that network. Admin A says yes, and Claude makes the change with its
   controller tool. belfry is not involved.
7. **Remember.** Claude proposes a declared-state change: "`HOME-MAIN`
   offers no fast roaming". Admin A approves. From now on, a sentinel that
   hears fast roaming offered again raises drift (R7, R12).

## In and out of the first version

**In:** everything in the requirements above; one belfry deployment; many
sites; several sentinels per site; Raspberry Pi 5 and generic Linux
(arm64 and amd64) sentinels; Windows sentinels (amd64 and arm64), dedicated
or shared, with fewer abilities ([13](13-windows-sentinels.md)).

**Out** (see [14](14-later.md)): reading controllers; changing network
devices; organisations above sites; SMS and push alerts; a screen on the
sentinel; sentinels on macOS or phones.

## Order of work

Each milestone is useful on its own, and is one or more pull requests.

1. **Skeleton.** The repository, CI, belfry's push-to-deploy, Postgres
   migrations, email-code sign-in, owners and site admins, the audit log
   ([02](02-architecture.md), [03](03-sign-in-roles-and-audit.md),
   [11](11-install-update-and-releases.md)).
2. **A passive sentinel.** Enrolment, the tailnet, the protocol, the passive
   checks (R1, R3–R11), observations and events in belfry, the sentinel and
   site pages in the console ([04](04-the-sentinel.md),
   [05](05-sentinel-protocol.md), [09](09-the-admin-console.md)).
3. **Claude reads.** The MCP read tools and OAuth
   ([08](08-claude-and-mcp.md)).
4. **Sentinels keep themselves current.** Self-update from GitHub releases
   ([11](11-install-update-and-releases.md)).
5. **Alerts.** Event rules, email, quiet hours ([07](07-events-and-alerts.md)).
6. **Declared state.** Adopt, review, approve, drift
   ([06](06-sites-and-declared-state.md)).
7. **Active stances and proposals.** Connect, with Claude's direct
   investigation tools; join loop, segmentation on a trunk port, walkabout
   with tagging from a phone, the LED, Claude's proposals
   ([04](04-the-sentinel.md), [08](08-claude-and-mcp.md)).
8. **Windows sentinels.** Passive and connect, the service, DPAPI, the
   embedded tailnet node, self-update ([13](13-windows-sentinels.md)).
9. **The rest.** Monitor mode, load tests, SSH sessions, passkeys
   ([04](04-the-sentinel.md), [10](10-remote-access.md),
   [03](03-sign-in-roles-and-audit.md)).

## Open questions

- Is "owner" a separate role, or simply a site admin of every site plus the
  right to create sites? [03](03-sign-in-roles-and-audit.md) assumes a
  separate role.
- Should a viewer be able to tag places during a walkabout (a resident
  carrying the sentinel while an admin watches remotely)?
- Is the first non-UniFi network close enough to matter for the first set of
  checks, or can vendor-specific reason codes and log patterns wait?
