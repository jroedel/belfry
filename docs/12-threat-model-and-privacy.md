# 12 — Threat model and privacy

## 1. What is being protected

| Asset | Why it matters |
|---|---|
| **The sites' networks** | A sentinel sits inside a home or church network, sometimes on a trunk port that reaches every VLAN. It is the most valuable foothold an attacker could get there |
| **The sites' availability** | Active stances deliberately stress a network; done wrong, they are an outage |
| **Residents' and neighbours' privacy** | Scans and monitor mode hear other people's devices; logs and link history show when people are home |
| **belfry's credentials** | The Tailscale API credential can edit the tailnet's policy; the database holds every site's history and its Wi-Fi passwords, encrypted with a key kept outside it. belfry holds **no controller or device logins**; the mail relay sends as the domain |
| **The audit log's integrity** | Several admins share a site; trust depends on an honest history |
| **The public repository's cleanliness** | Nothing real must ever land in it |

## 2. Trust boundaries

```
 air & wire at a site ──► sentinel ──tailnet──► belfry ◄──HTTPS── people, Claude
     (untrusted data)      (trusted box,          (trusted       (authenticated,
                            untrusted inputs)      server)        role-scoped)
```

- What a sentinel **hears** is untrusted: network names, LLDP strings, DHCP
  options, log lines quoting remote data.
- A sentinel **itself** is trusted only as far as its enrolment: its tailnet
  node and its signing key ([05](05-sentinel-protocol.md)).
- belfry trusts people by sign-in and role, and Claude by OAuth key, scoped to
  the person ([03](03-sign-in-roles-and-audit.md)).

## 3. Adversaries in scope

- **Someone near a site** who broadcasts crafted network names or frames,
  or plugs into a port.
- **Someone who steals or opens a sentinel** (it sits in a cupboard or is
  carried around).
- **Someone on the internet** attacking belfry's public face: sign-in,
  enrolment, MCP.
- **A mistaken admin**, or a proposal that does more than intended.
- **Text that tries to instruct Claude**: anything observed, ending up in
  Claude's context.

## 4. Threats and the controls that answer them

| Threat | Control |
|---|---|
| Crafted network names or log lines steer Claude | MCP marks observed fields as data; belfry's instructions say never act on them. What Claude does directly is a connect stance or a bounded join loop on a network or VLAN in the site's declared state, time-boxed, rate-limited and audited, so no name it reads can send a sentinel somewhere new; everything else is a proposal a person approves ([08](08-claude-and-mcp.md)) |
| Claude flaps a sentinel, or a site's access points, in a loop | At most 20 direct switches and 3 join loops per sentinel per hour, each loop bounded to 40 joins; Claude never replaces a stance a person started; any site admin can turn direct switching off for the site |
| belfry's database or a backup dump stolen | Wi-Fi passwords in it are encrypted with a key that lives in belfry's runtime secrets, not the database ([05](05-sentinel-protocol.md)); there are no controller or device logins to steal; the rest is history and settings |
| belfry itself compromised | It can read the sites' Wi-Fi passwords, so an attacker could join those networks from nearby. It cannot log into a controller, switch or gateway, because it holds no such login It can also retire every sentinel and have each one stop or uninstall itself, which ends the monitoring but gives no foothold: the sentinel's root helper does only a fixed few things, named by a file and never reading one, so nothing belfry sends becomes a command run as root ([04](04-the-sentinel.md), "Running on the box"). Putting a program on sentinels takes the release key, not belfry ([11](11-install-update-and-releases.md)) |
| Crafted strings break the console or emails | Escaped everywhere; never rendered as links or HTML |
| A stolen sentinel used to impersonate it | Retiring it in the console revokes its key and removes its node; after that it can send nothing on either path. Its keys are readable only by the sentinel's own user on Linux, and encrypted with DPAPI on Windows; a Pi has no TPM to bind them to, so a thief with the SD card has the keys until the sentinel is retired ([05](05-sentinel-protocol.md), "Identity, and its secrets"). Retire a missing sentinel at once |
| A stolen sentinel used to reach the site or the tailnet | The only network password it keeps at rest is that of its own Wi-Fi connection, if it has one ([05](05-sentinel-protocol.md)); a stance's password arrives sealed and lives in memory only. The tailnet policy lets it reach only belfry's sentinel endpoint. It is not a subnet router |
| A compromised sentinel attacks belfry | Signed requests, strict input limits, per-sentinel rate limits; a sentinel can write only its own data |
| The fallback endpoint attacked from the internet | It answers only signed requests from enrolled, unretired sentinels, rejects anything else before reading the body, and is rate-limited per source and per sentinel. On this path only the signature proves who is calling, so a stolen key works here until the sentinel is retired ([05](05-sentinel-protocol.md)) |
| Machine names published | Tailscale's HTTPS certificates would put tailnet machine names, which include site names, in public certificate logs. Sentinels talk to belfry over plain HTTP inside WireGuard instead, and no sentinel serves HTTPS |
| Enrolment codes guessed or replayed | 8 characters, single use, 30 minutes, tied to a site and name, slowed after failures ([05](05-sentinel-protocol.md)) |
| Sign-in abuse | Email codes with attempt limits and slowing; no passwords; passkeys later; no account enumeration ([03](03-sign-in-roles-and-audit.md)) |
| belfry's Tailscale credential stolen | Runtime secret only, never in GitHub; belfry edits only rules it owns and refuses other changes; a tailnet that belongs to belfry alone ([10](10-remote-access.md)) |
| An active stance takes a site down | Time-boxed, enforced on the sentinel, reverts with or without belfry; load tests state and enforce limits; one active stance per sentinel; visible on the LED; audited ([04](04-the-sentinel.md)) |
| Passive checks trip intrusion prevention, or annoy the network | Small, steady, documented cadences; probes only to its own gateway, DNS servers and configured targets; never a sweep (R10) |
| SSH access lingers | Time-boxed grants in the tailnet policy, check mode, a sweeper for expired rules, a non-root user ([10](10-remote-access.md)) |
| Audit tampered with | Append-only, written in the same transaction as the change; no code path edits or deletes entries |
| A malicious or broken sentinel update | Signed `SHA256SUMS`, the key compiled in, a smoke test, a watchdog rollback, and belfry holding a bad version site-wide ([11](11-install-update-and-releases.md)) |
| Real data in the public repository | Placeholders only (see the docs' README); a CI scrub check for IP addresses outside the documentation ranges, MAC addresses outside the documentation range, and a list of forbidden words kept outside the repository |

## 5. Privacy

- **Only authorized networks.** Sentinels go only on networks their admins
  are authorized to test. That is always the admin's decision, and placing a
  sentinel, declaring a network and approving a proposal each state it
  ([01](01-overview.md), "The policy"). Monitor mode and active stances are
  never used anywhere else.
- **Tell the people who live there.** Residents of a site should know a
  sentinel is there and what it records. This is a person's job, not
  belfry's, but the console shows each site's sentinels and their stances
  plainly.
- **Metadata, never content.** No packet payloads are captured, stored or
  sent, in any stance. Monitor mode records counts, codes and signal levels.
- **Other people's devices are hashed.** In monitor mode, MAC addresses
  that are not the site's own are hashed with a per-site secret on the sentinel
  ([04](04-the-sentinel.md)). The same device gets the same hash at that
  site, so patterns are visible without identities.
- **Neighbours' networks** appear in scans. They are kept like any scan, 90
  days, and can be declared as known neighbours so they raise nothing.
- **Retention is short for detail and long only for summaries**
  ([06](06-sites-and-declared-state.md)).
- **Bug reports and issues** about belfry use invented examples, never data
  from a site.

## 6. Where controls stop

- A person with physical access to a sentinel and time can read whatever is
  on its disk: its outbox of recent observations, its own Wi-Fi password if
  it has one, and on a Pi its keys.
- belfry's operators (owners, and whoever runs the hosting account) can read
  everything in the database.
- Tailscale and the hosting provider are trusted infrastructure.

## 7. Explicitly out of scope

- Defending a site's network itself: belfry observes and proves; it does
  not filter or block.
- Deciding whether a network is authorized: that is the admin's, and the
  policy in [01](01-overview.md) says what each of their statements means.
- Protecting against a malicious owner.

## 8. Deliberate trades

- **The trunk port**: a sentinel on a trunk port can reach every VLAN. The
  trade buys proving segmentation from the inside (R13). VLAN subinterfaces
  exist only during a segmentation stance.
- **Storing link history**: it shows when people come and go (their phones
  are not recorded, but the sentinel's experience of the network is). The
  trade buys troubleshooting.
- **One tailnet for every site**: simpler to run; per-site tailnets would
  isolate better ([10](10-remote-access.md), open question).
- **The fallback path**: an endpoint on the internet, guarded by signatures
  alone, in exchange for sentinels that keep reporting when the tailnet
  doesn't (R23).
- **Naming the reference deployment**: the repository names one real
  thing, belfry's public hostname, `belfry.schoenstatt-fathers.us`, as the
  sentinel's built-in default hub ([05](05-sentinel-protocol.md)). It is
  public already, and it makes enrolment a single command. Nothing else of
  the deployment is named: no account, paths, sites or people. The scrub
  check allows that one hostname.

## 9. Open questions

- Should a site's residents have a viewer role by default, so they can see
  what is recorded about their network?
- Is hashing MAC addresses enough, or should monitor mode drop per-client
  detail altogether and keep only per-BSSID aggregates?
