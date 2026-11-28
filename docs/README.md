# belfry documentation

What belfry and its sentinels do, decided before they are built. The order is
the order of dependency: each document builds only on the ones before it.

**belfry** is a small hub, a Go web server with a Postgres database, that
collects what **sentinels** report about the networks they sit on. A
sentinel is a Linux box (typically a Raspberry Pi) or a Windows PC placed in
a network that its admins are authorized to test. It reports **only its own perspective**: its own link,
its own logs, what it hears on the air, and what arrives on its port. People
use belfry through an admin console; Claude uses it through MCP. belfry is
one tool among several. It does not manage network devices, and it does not
read controllers (see [01](01-overview.md), "What it is not").

| Doc | What it decides | Status |
|---|---|---|
| **Foundation** | | |
| [01 Overview](01-overview.md) | What belfry and sentinels are for, who uses them, what is in and out, the requirements, one incident end to end, the order of work | drafting |
| [02 Architecture](02-architecture.md) | One repository, two binaries, Postgres and SQLite, the tailnet between them, the data model, the code's layout | drafting |
| **People** | | |
| [03 Sign-in, roles and audit](03-sign-in-roles-and-audit.md) | Email codes and passkeys, sessions, owners, site admins and viewers, the audit log, MCP authorization | drafting |
| **The sentinel** | | |
| [04 The sentinel](04-the-sentinel.md) | What it sees, the checks it runs, its stances and how they change, the trunk port, the LED, hardware | drafting |
| [05 The sentinel protocol](05-sentinel-protocol.md) | Enrolment, identity, reaching belfry over the tailnet, what is sent, commands, working offline, versions | drafting |
| **belfry** | | |
| [06 Sites and declared state](06-sites-and-declared-state.md) | The site model, what a site should look like, adopt → review → approve, drift, retention | drafting |
| [07 Events and alerts](07-events-and-alerts.md) | What counts as an event, which events become alerts, email, quiet hours | drafting |
| [08 Claude and MCP](08-claude-and-mcp.md) | The read tools, the tools Claude investigates with directly and their limits, the proposal tools, a proposal's life, the boundary with controller tools | drafting |
| [09 The admin console](09-the-admin-console.md) | The screens, use on a phone, walkabout tagging, approvals | drafting |
| **Operations** | | |
| [10 Remote access](10-remote-access.md) | The tailnet, tags and policy, SSH sessions granted for a time and taken back | drafting |
| [11 Install, update and releases](11-install-update-and-releases.md) | Deploying belfry, installing a sentinel, sentinels updating themselves, CI, the signing key | drafting |
| [15 CI and CD](15-ci-cd.md) | How the pipeline does what 11 decides: the checks, dependency and Go bumps, and where each piece came from in the sibling repositories | drafting |
| [12 Threat model and privacy](12-threat-model-and-privacy.md) | What is protected, from whom, the controls, the safety of active stances, monitor mode and privacy | drafting |
| **Platforms** | | |
| [13 Windows sentinels](13-windows-sentinels.md) | Dedicated and shared PCs, what Windows can and can't report, the embedded tailnet node, the service, DPAPI, install, update and remote access | drafting |
| **Later** | | |
| [14 Later](14-later.md) | What was considered and left out of the first version | outline |

Status is one of **outline** (headings and what is known), **drafting**
(being worked through), or **agreed** (signed off).

A document with questions still open ends with its **Open questions**. A
question the documents do not answer goes there, rather than being decided
in code.

## Examples are invented

This repository is public. Nothing in it describes a real network, a real
person or a real place, and nothing in it ever will, with the one exception
of the reference deployment's public hostname (in the table below): not in the docs, the
code, the tests, the issues or the pull requests. Examples use:

| Kind | Placeholder |
|---|---|
| Sites | *site A*, *site B* |
| Sentinels | `s1`, `s2`, or `a-hall`, `a-office` |
| Network names | `HOME-MAIN`, `HOME-IOT`, `GUEST` |
| IPv4 | the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| IPv6 | `2001:db8::/32` |
| MAC addresses | the documentation range `00:00:5e:00:53:00`–`ff` |
| Domains | `example.org`, `belfry.example.org`. One exception: the sentinel's built-in default hub names the reference deployment, `belfry.schoenstatt-fathers.us` ([05](05-sentinel-protocol.md)) |
| People | *admin A*, *viewer B* |

Apart from that one public hostname, the real deployment's accounts, paths,
sites and people live in its configuration and its database, never in this
repository.

## Words used throughout

- **belfry**: the hub, and its binary `belfry`.
- **sentinel**: a box at a site, and its binary `sentinel`.
- **site**: one network that its admins control, such as a house or a church
  campus.
- **perspective**: what a sentinel can see from where it stands, as opposed
  to the network at large.
- **stance**: what a sentinel is doing right now. **Passive** is the default;
  the others are **active** and always time-boxed.
- **declared state**: what a site should look like from its sentinels'
  perspectives. **Drift** is any difference between that and what they
  report.
- **proposal**: a change Claude asks for, which a site admin approves or
  declines. Changing how a sentinel connects to the site's own networks, and
  a bounded join loop there, are not proposals; Claude does them directly,
  within limits
  ([08](08-claude-and-mcp.md)).
- **tailnet**: the private Tailscale network that belfry, the sentinels and
  the admins' own devices share.
