# 04 — The sentinel

A sentinel is a trusted client. It sits in a network like any other device and
reports **what it experiences from where it stands**, nothing more. It does
not ask the controller, does not log into other devices, and does not sweep
the network. When belfry or an admin asks, it changes **how** it stands: it
joins another way, moves, or listens differently, and reports that.

## What it sees: four perspectives

1. **Its own link and logs.** For each interface: the connection (network
   name, BSSID, band, channel, width, security negotiated, fast roaming,
   PMF; or wired speed, duplex and VLAN), the address, gateway, DHCP and DNS
   servers it was given, signal and noise, transmit and receive rates,
   retries, beacon loss. Its probes: gateway latency, DNS, DoT, HTTP, NTP.
   Its own logs: kernel, Wi-Fi driver, `wpa_supplicant`, DHCP client.
2. **The access points it can hear.** Periodic Wi-Fi scans: BSSID, network
   name, channel, width, signal, security, and the capabilities each
   advertises.
3. **What arrives on its port.** Received without asking: spanning-tree
   BPDUs, LLDP, DHCP offers (including from a second, unexpected DHCP
   server), router advertisements, and the multicast and broadcast that reach
   it (mDNS, SSDP), counted and summarised, not stored line by line. On a
   **trunk port** this includes every tagged VLAN it brings up.
4. **The air, in monitor mode.** Only in the monitor stance, on a radio that
   supports it: frame **metadata**, never payloads. See "Monitor" below.

## The passive stance: the checks

The default, always on. Cadences are chosen to be small, steady and
predictable (R10): no bursts, no scanning other hosts, nothing that looks like
an attack.

| Check | What | Cadence | Feeds |
|---|---|---|---|
| Link state | Everything in perspective 1 that nl80211 / ethtool / netlink report | 10 s, and on every change (netlink events) | link rows, `wifi.*` / `wired.*` metrics, events |
| Join phases | Each authentication, association, handshake, DHCP and first-traffic step, with timings and reason/status codes, from `wpa_supplicant`'s control socket | as they happen | `join.*` events (R1) |
| Gateway | ICMP echo to the default gateway | 10 s | `probe.gw.ms`, `probe.gw.loss_pct` (a minute's summary) |
| DNS | An A query for the site's name to each DNS server the link was given, and to the site's own list | 60 s | `probe.dns.ms`, failures |
| DoT | A TLS-wrapped DNS query to each of the site's encrypted-DNS servers (port 853) | 60 s | `probe.dot.ms`, failures (R3) |
| HTTP | A GET of each of the site's 204 addresses, not following redirects | 60 s | `probe.http.ms`, status, captive portal detected |
| Clock | NTP offset against the site's time servers | 15 min | `clock.offset_ms` (R11) |
| Scan | Wi-Fi scan on the link radio (passive scan where the driver allows) | 5 min, never while a join is in progress | scan rows, findings (R7) |
| Port listen | BPDUs, LLDP, DHCP servers' replies, router advertisements, multicast counts | always, on wired interfaces (raw socket, receive only) | a port item each minute, `port.*` events (R8) |
| Logs | Kernel ring, the Wi-Fi driver, `wpa_supplicant`, the DHCP client, via the journal | as they happen | log lines that match a filter (R9) |

**What the link reader sends** (link state, R4–R6). Every ten seconds it
reads each interface: up and carrier, MAC address, addresses, the default
gateway when the route goes through it, a wired link's speed and duplex,
its VLAN, and for Wi-Fi the network, BSSID, band, channel and frequency,
from nl80211. Polling stands in for netlink's change events for now, so a
change shows within ten seconds rather than at once.
- **Which interfaces**: every one but the loopback and the virtual ones
  (`tailscale*`, `docker*`, `veth*`, `br-*`, `virbr*`), unless
  `sentinel run --iface eth0,wlan0` names them.
- **A failed read isn't a change.** When the station can't be read (the
  Raspberry Pi's brcmfmac now and then interrupts the query) but the link
  still has carrier, the link keeps the network it was last read on, for up
  to a minute, and that sample adds no signal or rates. Only a read that
  works says a link isn't associated. Reads that keep failing past the
  minute send the link without its network, and the journal says so once.
- **A link item** is sent whenever an interface's state changes, and once
  at start ([05](05-sentinel-protocol.md), "What is sent", for its
  fields).
- **Events**: `link.up` and `link.down` (carrier came or went, or the
  interface went away), `link.speed_changed` (`from_mbps`, `to_mbps`),
  `join.roamed` (another BSSID of the same network: `ssid`, `from`, `to`)
  and `join.band_changed` (`from`, `to`).
- **`link.weak`** (`signal_dbm`, `below_dbm`): below the site's weak
  signal for a minute, said once until the signal recovers. The weak signal
  is the `weak_dbm` threshold of the site's declared state
  ([06](06-sites-and-declared-state.md)), which reaches the sentinel in its
  settings; −75 dBm when the site declares none. A change takes effect at
  the next reading, without a restart.
- **Metrics**, a minute's summary each: `wifi.rssi_dbm`, `wifi.tx_mbps`,
  `wifi.rx_mbps`, `wifi.retries` (transmit retries in each ten seconds),
  and `wired.speed_mbps`.
- **Not yet read**: the DHCP server a link got its address from (R6).
  Where nl80211 or `/sys/class/net` can't be read, the sentinel logs once
  that the ability is missing and reports what it can.

**What the scan reader sends** (R7). Every five minutes, a scan item for
each Wi-Fi radio: every access point heard in the last two rounds, with its
network, BSSID, band, channel, signal, security, fast roaming and PMF.
- **Passive where it can be.** It reads the scan results the kernel already
  keeps first: where NetworkManager or `wpa_supplicant` runs, they scan
  regularly, and reading what they heard puts nothing on the air. Only when
  nothing heard is newer than five minutes does the sentinel scan itself,
  which sends probe requests as any client does.
- **Security** is read from each access point's RSN element: `open`,
  `owe`, `wpa2-psk`, `wpa3-sae`, `wpa3-transition`, `wpa2-enterprise`,
  `wpa3-enterprise-192` or `other`. A network with no RSN element shows as
  `open`, which WEP and WPA1-only networks do too.
- **Not yet**: the Wi-Fi generation (HT, VHT, HE, EHT) of what it heard,
  and belfry's findings from scans (`scan.mixed_security`, `scan.overlap`,
  `scan.new_network`, [07](07-events-and-alerts.md)).

**What port listen sends** (R8). On Linux, on every wired interface that
is up with a cable in (not a VLAN subinterface; `--iface` limits it as it
does the link reader), the sentinel hears what arrives without asking for
anything. It opens a packet socket bound to the interface, with a filter
in the kernel that hands over only spanning-tree BPDUs (to the
spanning-tree group, and Cisco's PVST+ group), LLDP, IPv4 DHCP servers'
replies (UDP from port 67) and IPv6 router advertisements; the rest of the
port's traffic never reaches the sentinel. It sends nothing, and doesn't
put the interface into promiscuous mode: it joins the bridge and LLDP
multicast groups, which a network card otherwise drops. A frame with a
VLAN tag is left out, so on a trunk only the untagged network counts.
- **A port item each minute**, for each interface it hears
  ([05](05-sentinel-protocol.md), "What is sent", for its fields): how many
  BPDUs and topology changes, the last BPDU's root bridge, sending bridge
  and protocol (`stp`, `rstp`, `mstp`, `pvst+`); the LLDP neighbour whose
  announcement still holds; each DHCP server whose reply reached the port;
  each router that advertised itself. A minute that heard nothing is sent
  too, as `{}`: silence is evidence that a port faces no bridge. An
  interface whose listener can't run sends no port item, and the sentinel
  logs why once and tries again each minute.
- **Events**, each said when something starts, not on every frame:
  - `port.bpdu_seen` (`root`, `bridge`, `proto`, `from`): the first BPDU
    after ten minutes without one, and the first since the sentinel
    started;
  - `port.topology_change` (the same fields): a BPDU with the topology
    change flag, after five minutes without one;
  - `port.lldp_changed` (`chassis`, `port`, `name`, `port_desc`, and
    `was_chassis`, `was_port`, `was_name` for the one before): a neighbour
    other than the one heard last, the first since the sentinel started,
    or the neighbour gone when its announcement ran out;
  - `port.second_dhcp` (`server`, `mac`, `first`, `offered`): a DHCP
    server other than the first this port heard since the sentinel
    started, once for each.
- **What it can't hear.** A DHCP server's reply reaches the port only when
  it is broadcast or addressed to the sentinel, so a second server
  answering other clients by unicast goes unheard. Port listen never asks
  (a DHCP discover would), as passive checks don't.
- **Not yet**: the multicast and broadcast counts (mDNS, SSDP). Windows
  sentinels have no port listen ([13](13-windows-sentinels.md)).
- It needs `CAP_NET_RAW`, which the service has.

**What the journal reader sends** (R9). Lines as they are written to the
journal by the kernel, `wpa_supplicant`, NetworkManager, `dhcpcd` and
`systemd-networkd`, each a log item with its source (`kernel`, or the
unit's name) and the journal's own time. The kernel's lines are kept only
when they mention the network (a Wi-Fi or Ethernet interface or driver, a
carrier, a link going up or down), since the ring is mostly about other
things.
- **Events**: a line matching a pattern is also an event,
  `log.firmware_error` (the radio's firmware failed or crashed) or
  `log.driver_reset` (a driver or adapter reset), with the line in its
  body. The patterns are data in the binary, versioned with it.
- **At most 600 lines a minute.** What is over is counted, and the count
  sent as `log.dropped_lines`, so a driver printing in a loop can't fill
  the outbox. A line is cut at 2000 bytes.
- It runs `journalctl --follow --output=json` as a member of the
  `systemd-journal` group, and starts it again if it stops. Without
  `journalctl`, the sentinel logs once that the journal can't be read.

**What the probes send.** Each target is its own series, named by the
item's `target` ([05](05-sentinel-protocol.md)): `gateway` for the link's
own, and otherwise the server as the site's settings name it. A probe that
answers adds a time in milliseconds; one that doesn't adds nothing, and
three failures in a row make a **`probe.failing`** event for that target
(half a minute for the gateway, three minutes for the rest), with the
error in its body. The next answer makes **`probe.recovered`**, on the
interface the failure named, so the two share an episode: a probe that
failed before there was any route names none, and its recovery names none
either. A failing target the sentinel stops probing can't recover, so it
makes **`probe.stopped`** instead, on that same interface, with `why`:
`no longer a probe target` once the site's targets or the link's DNS servers
no longer name it (within a minute), or `the probes ended` when a connect
stance's probes end. While the link has no DNS servers of its own to read,
no DNS server is taken as removed. The sentinel stopping isn't an end: it
probes the same targets once it is back.

Every batch also lists **what is failing now** ([05](05-sentinel-protocol.md),
"What is sent"), so belfry doesn't depend on an ending event that a crash or
a power cut lost. After a start the list is left out until every target has
answered once or failed three times in a row, and the link's own DNS servers
have been read: about three minutes, or about half an hour when a time
server doesn't answer, since those are asked every 15 minutes.

An HTTP
address that answers anything but 204 is a failure too, and the first such
answer is a **`probe.captive_portal`** event with the status and where a
redirect pointed; it isn't repeated while it lasts. A DNS answer that is
an error, or holds no address, is a failure: a resolver that can't
resolve a name that exists is what the probe is for. An NTP server that
says it is unsynchronised is a failure, not an offset. Each round's probes
run at once, so eight slow targets can't make a round outlast its minute.

**What a platform can't do is said, not faked.** On Linux, the gateway
comes from the kernel's routing table and the link's DNS servers from
`/etc/resolv.conf` (behind systemd-resolved, from its own copy, so the
servers the network handed out are probed rather than the local stub). The
gateway is pinged with an unprivileged ICMP socket where the system allows
one, and a raw one otherwise. Where one of these can't be read or sent,
the sentinel logs it once and skips the probes that need it.

**What the join reader sends** (join phases, R1). On Linux it attaches to
the `wpa_supplicant` the operating system runs for each link radio, at its
control socket in `/run/wpa_supplicant` or `/var/run/wpa_supplicant`, and
reports each join as it happens: `join.attempt` (`bssid`, `band`), a
`join.phase` for each of `auth`, `assoc` and `handshake` with its `ms`, then
`join.failed` (`phase`, `reason`, `after_ms`) where one stopped, and
`join.disconnected` (`bssid`, `reason`, `after_ms`, `locally_generated`)
when a joined link ends. The address and first traffic are the system's, so
it has no `dhcp` or `first_traffic` phase. "Network not found", which an
idle supplicant says after every scan, is a failure only when it ends an
attempt. Stance radios aren't followed here: the stance reports their joins.
- **It needs the socket's group**, and `sentinel install` gives it to the
  service ([11](11-install-update-and-releases.md)). Whoever may open the
  control socket may also reconfigure the supplicant, so this is a real
  grant. It is made because on some systems the socket is the only record
  of a join: on Raspberry Pi OS, where dhcpcd starts `wpa_supplicant`, it
  starts it without `-s`, and not one of its lines reaches syslog or the
  journal, even at debug level. All the system logs is dhcpcd's
  `carrier lost` and `carrier acquired`; why the link dropped, which access
  point the supplicant chose next and on which band are only on the socket.
  **The journal is no fallback for join phases there.**
- Where the service can't open the socket anyway (installed by an older
  sentinel, or before the supplicant's folder existed), the sentinel says
  once in its journal that joins on that radio aren't followed. Its first
  update check, about 10 minutes after it starts, asks the helper to bring
  the units up to date, which gives it the group and restarts it
  ([11](11-install-update-and-releases.md), "Sentinels update themselves",
  step 10). Running `sentinel install` again does it at once. A supplicant with no control
  socket (NetworkManager's speaks D-Bus) is said once too.
- It tries again each minute, so a supplicant that starts or restarts later
  is followed.

**Scan findings** are worked out by **belfry**, not the sentinel, because
most of them need the declared state, which only belfry holds
([06](06-sites-and-declared-state.md)). The sentinel sends each scan
whole; belfry finds a network name heard with two different security
settings, channels that overlap on 2.4 GHz, and new networks, and raises
drift for fast roaming advertised where the declared state says it
shouldn't be or a declared network not heard by a sentinel that should
hear it. A scan counts toward
"not heard" only if it heard the network its own radio is associated with,
by BSSID, or by name where the scan gives no BSSID: one that didn't wasn't
listening, and what it did hear still counts as heard. The sentinel scans
for every network with the zero-length wildcard SSID; a driver that scans
in its firmware, such as the Raspberry Pi's brcmfmac, keeps only what was
asked for, and sentinels up to v0.2.0 asked for a one-byte name by mistake.

**Log filters** keep lines about association, authentication, disconnection
reasons, firmware errors, driver resets, DHCP, link up/down and carrier. They
drop the rest. The patterns are data, versioned with the sentinel, so a new
driver's messages can be added without code.

**Probe targets** come from the site's settings in belfry, on the site's
*Probe targets* page, which its admins edit. Probes go only to those
targets and to the sentinel's own gateway and DNS servers. A site starts
with belfry's defaults, which probe three kinds of target at once, so a
failure says where it is: the site's own network (its gateway and the DNS
servers its DHCP hands out, always probed), belfry itself, and a few public
services.

| Target | Default |
|---|---|
| Name every DNS and DoT probe looks up | belfry's own host name |
| DNS servers, besides the link's own | `1.1.1.1`, `9.9.9.9` |
| Encrypted-DNS (DoT) servers | `one.one.one.one`, `dns.quad9.net` (port 853) |
| HTTP addresses that answer 204 | belfry's `/v1/204`, then `http://connectivitycheck.gstatic.com/generate_204` |
| Time (NTP) servers | `pool.ntp.org`, and belfry's clock, always |

A site that never changed its targets follows the defaults when a later
belfry changes them; one that did keeps its own until an admin chooses
*Use belfry's defaults*. Each list holds at most 8 entries. A DNS server
is an address; a DoT server is a host name, because the name is what its
certificate is checked against; an NTP server is either; a port is added
only when it isn't the usual one. A name must have a dot in it, so that a
site's search domain can't turn it into another. Every change is in the
audit log as `site.update`, and reaches the site's sentinels as a
`settings.update` the next time they ask for commands
([05](05-sentinel-protocol.md)).

## Stances

A stance is what the sentinel is doing. **Passive** is the only stance without
an end time. Every other stance is **active**: it has a duration, it is shown
on the LED, and **the sentinel reverts to passive by itself** when the time
is up, when it finishes, or when it loses belfry on both paths
([05](05-sentinel-protocol.md)) for longer than the stance's **offline
limit**: 10 minutes unless the stance says otherwise, and 2 minutes for a
connect with `path: all` (R18). The expiry is stored on the sentinel, so a reboot or an
unreachable belfry never leaves it running.

| Stance | Does | Needs | Typical length |
|---|---|---|---|
| **passive** | The checks above | | always |
| **connect** | Connects a different way and runs the passive checks there: Ethernet or Wi-Fi; on Wi-Fi a given network, band, access point (BSSID), security, fast roaming on/off, PMF, MAC randomisation; on a trunk, a given VLAN. See "Connect" below | The interface; the network's saved credential ([05](05-sentinel-protocol.md), "Credentials") | 5 min–4 h |
| **join loop** | Joins and leaves N times with each of one or more settings, recording every phase and its timing; stops early if asked | Wi-Fi interface | 10–60 min |
| **walkabout** | Samples the link every second (and scans every 30 s) while a person carries it; samples are tagged with places from a phone ([09](09-the-admin-console.md)) | Wi-Fi interface; a USB-C power bank or a laptop's battery | 10–60 min |
| **segmentation** | On a trunk port, brings up each declared VLAN in turn, gets an address by DHCP, and tests the site's reachability matrix: what must and must not be reachable from that VLAN (other VLANs' gateways, named hosts, the internet), then tears it down | Wired interface on a trunk port; declared VLANs ([06](06-sites-and-declared-state.md)) | 5–20 min |
| **load** | Measures throughput and latency under load (bufferbloat) to another sentinel at the same site, or to a configured test server | A peer sentinel or a test server | 1–10 min |
| **monitor** | Puts a monitor-capable radio on a channel (or a hop list) and records frame metadata | Monitor-capable adapter | 5–60 min |

- **Who switches**: a site admin, directly from the console. **Claude**,
  acting for a site admin, starts **connect** and **join loop** directly
  (within the limits in [08](08-claude-and-mcp.md), "Investigating
  directly"), because an investigation is a run of quick steps; every other
  active stance it proposes, and a site admin approves. Every switch and every revert is
  audited.
- **One active stance at a time** per sentinel. A sentinel with two radios may
  run monitor on one while staying passive on the other. That is a single
  stance, *monitor*, whose parameters name the radio.
- **The passive link survives** where it can. Connect (on the link radio)
  and join loop use the link radio, so the sentinel reports less until it reverts. Walkabout
  keeps the link. Segmentation uses VLAN subinterfaces and leaves the native
  VLAN's link alone.
- **Stopping**: an admin can stop any active stance at once from the console;
  the sentinel reverts within seconds.
- **As built.** belfry keeps each stance it asks for: who asked, why, its
  end, and how it ended (`finished`, `stopped`, `replaced`, `timer`,
  `offline`, `unreachable`, `restarted`, or `refused:` with the sentinel's
  reason). A stance lasts from 1 minute to 4 hours. Starting one audits
  `stance.switch`; a person's Stop audits `stance.stop`; a stance the
  sentinel ends by itself is audited as `stance.revert` by the sentinel. On
  the sentinel, the running stance's id and end are kept in a file in its
  state directory. A sentinel can't take a stance up again after a restart
  (its network password lived only in memory), so after one it reports the
  stance reverted, `restarted`, or `timer` if its end has passed. A kind of
  stance the sentinel can't run is refused, with why.
- **Load is bounded**: a load test states its maximum rate and duration, and
  the sentinel enforces both.

### Connect

The stance an investigation uses most: "now try it over Wi-Fi", "only the
6 GHz radio of the hall access point", "the same network with fast roaming
off". Its parameters:

| Parameter | Values |
|---|---|
| `via` | `wired` or `wifi`, and which interface if there are several |
| `network` | a network name from the site's declared state (Wi-Fi), or a declared VLAN (trunk) |
| `band`, `bssid` | limit Wi-Fi to a band (2.4, 5, 6 GHz) or to particular access points |
| `security`, `fast_roaming`, `pmf`, `mac` | how to join: WPA2 or WPA3, fast roaming on or off, PMF required, optional or off, the sentinel's own or a random MAC address |
| `path` | `test`: only the checks run over the new connection, and the sentinel keeps reaching belfry the way it did. `all`: everything goes over it, belfry included, which is the true client's view |
| `for` | how long, 5 minutes to 4 hours; 30 minutes unless said |

- **A new connect replaces the current one** without passing through
  passive, so an investigation can step from one setting to the next.
- **`path: test`** is the default whenever the sentinel has another way to
  reach belfry (a Pi on PoE testing its Wi-Fi). The probes are bound to the
  tested interface.
- **`path: all`** is used when there is no other way (a laptop with one
  radio), or when the question is the whole experience. Then the sentinel
  protects itself: if it hasn't reached belfry over the new connection
  within **2 minutes**, it goes back to how it was connected before and
  reports `stance.reverted` with the reason `unreachable`.
- **Results come back at once**: the join's phases and timings, the address
  it got, and the first round of probes are sent as soon as they happen, not
  with the next batch ([05](05-sentinel-protocol.md)).

**As built (Linux, `path: test`, Wi-Fi).** The sentinel joins through the
wpa_supplicant `sentinel install` runs for each stance radio
([11](11-install-update-and-releases.md)), so the service joins networks
without root. The parameters, as `stance.set` carries them
([05](05-sentinel-protocol.md)): `via` (`wifi`), `iface` (empty picks a
stance radio), `network`, `band`, `bssids`, `security` (`open`, `owe`,
`wpa2-psk`, `wpa3-sae`, `wpa3-transition`; empty tries WPA2 and WPA3 with a
password, open without), `fast_roaming` (on only, off only, or as offered),
`pmf` (`required`, `capable`, `off`) and `mac` (`own` or `random`), and
`path` (`test`, or `all`). Enterprise networks are refused before the
stance starts; so is a stance with no Wi-Fi radio to spare, or one that
needs a password and carries none.

- Every attempt is reported as it happens: `join.attempt` (`network`,
  `bssid`, `band`), then a `join.phase` for each of `auth`, `assoc`,
  `handshake`, `dhcp` and `first_traffic` (`ms`, `status`), or a
  `join.failed` (`phase`, `reason`, `after_ms`) where it stopped. A wrong
  password is a `handshake` failure, `WRONG_KEY`. wpa_supplicant tries
  again by itself; each try is reported, and the stance goes on until its
  end.
- Joined, the sentinel gets an address by DHCP and puts it, with a default
  route, on the radio at metric 4000, so its own routes, the one to belfry
  included, still win. The first traffic is a ping to the network's
  gateway. Then the passive probes run over that radio alone (each bound
  to it), against the network's own gateway and DNS servers and the site's
  targets, with the stance `connect`. The first round runs at once, not a
  minute later, and ends with a `check.ran` event (`why: first`), so
  belfry knows the first probes are all in.
- A disconnection is `join.disconnected` (`bssid`, `reason`, `after_ms`,
  `phase`, `locally_generated`); the address comes off until the next
  join.
- Events and observations from a stance go to belfry within seconds, not
  with the minute's batch.
- When the stance ends, the sentinel leaves the network, takes the address
  off and gives the lease back.
- **`path: all`, as built**, puts the default route on the radio at metric
  10, below what DHCP clients and NetworkManager use, so all of the
  machine's traffic takes it, belfry's included, and drops the
  connections to belfry made the old way. If belfry hasn't answered over
  it 2 minutes after the route went on, the sentinel leaves the network,
  which takes the route off, and reports `stance.reverted` with
  `unreachable` the way it was connected before. The stance's offline
  limit is 2 minutes. The radio is still one the sentinel has to spare:
  moving the radio that carries the sentinel's own connection waits for
  the Windows sentinel ([13](13-windows-sentinels.md)).
- **On a VLAN, as built** (`via: vlan`, with `iface` the trunk and `vlan`
  the id): only a VLAN the current declared state names on that
  sentinel's trunk. The sentinel makes the VLAN's subinterface as a
  segmentation run does ("Segmentation on a trunk port"), gets an
  address by DHCP, and runs the probes over it alone, with `path: test`
  or `all` as on Wi-Fi. There is no join to follow, so its phases are
  `dhcp` and `first_traffic`; without an address it asks again every 30
  seconds, each failure a `join.failed` in `dhcp`. When the stance ends,
  the subinterface is deleted. The console's connect page offers the
  declared VLANs beside the networks.

### Join loop

"Does it join faster with fast roaming off?" asked twenty times rather
than once. **As built (Linux, Wi-Fi):** the sentinel joins one of the
site's networks on a radio it has to spare, through the same
wpa_supplicant, DHCP and first ping as a connect, follows the join to its
first traffic, then gives the lease back and leaves, so every join starts
from nothing. Its parameters, as `stance.set` carries them
([05](05-sentinel-protocol.md)): `network`, `iface`, `bssids`, one or two
`settings` (each with a `name`, and `band`, `security`, `fast_roaming`,
`pmf`, `mac` as for a connect), `joins` with each setting (1 to 20),
`gap_s` between joins (5 to 300), and `run`, the test run its results
belong to.

- Each join is a `test` item of the run, of type `join`: its setting and
  number, the access point and band, each phase's milliseconds (`auth`,
  `assoc`, `handshake`, `dhcp`, `first_traffic`), the total, and, for one
  that didn't get through, the phase it `failed` in and why. A join that
  hasn't reached its first traffic within 20 seconds fails in the phase
  it had reached.
- When the joins are done, a `test.finished` event sums them up per
  setting (joins, how many got through, where the others failed, and the
  median of each phase over those that got through), and the stance ends
  as `finished`. Stopped early, by its end or a person, it still sums up
  what it did, with `stopped: true`.
- The joins don't raise `join.*` events: the run holds them.

### Walkabout

A person carries the sentinel from room to room, on a power bank, and taps
the room they are in on their phone ([09](09-the-admin-console.md), "On a
phone"). Coverage is a map, and only walking makes one (R19). **As
built (Linux, Wi-Fi):** the walkabout only reads. The sampled radio stays
attached as it was, so the sentinel's own link to belfry and its passive
checks go on while it is carried. Its parameters ([05](05-sentinel-protocol.md)):
`iface`, the radio to sample, and `run`, the test run. Without `iface` it
samples the radio that carries the default route, or else one attached to
a network, or else the first. It lasts 10 to 60 minutes, 30 unless given.

- **Once a second**, a `test` item of type `sample`: whether the radio is
  attached, and if so the network, access point, band, channel, signal,
  transmit and receive rates, and the transmit retries since the sample
  before. A radio it can't read is skipped, and the gaps show where.
- **Every 30 seconds**, a `test` item of type `scan`: what that radio heard,
  as a scan item has it. A scan runs beside the samples, one at a time.
- Each sample and scan carries the **place tag** the sentinel was last sent
  as `place.tag`: the tag's id, not its name, so a sample is stamped in
  the room it was taken, whatever the clocks or a slow batch do. An undone
  tag is sent again as the one before it.
- At its end it sums up with `test.finished`: samples, scans, and how many
  seconds the radio couldn't be read.
- What it reports while walking, its links, scans and probes, describes
  the rooms it passed through, not the place it is declared at: drift and
  a draft of the declared state leave out everything a sentinel reported
  while a walkabout ran ([06](06-sites-and-declared-state.md), "Drift").

### Segmentation on a trunk port

A sentinel plugged into a trunk port (its native VLAN plus tagged VLANs) can
check segmentation from the inside, which nothing else can:

1. For each VLAN in the declared state, create `eth0.<vid>`, run DHCP, and
   record the address, gateway and DNS it gets (checking R6 per VLAN).
2. Try each entry of the reachability matrix from that VLAN: a TCP connect
   or an ICMP echo to the target, nothing more. Each result is **reachable**,
   **unreachable** (refused, or an ICMP error) or **filtered** (no answer).
   A **must** passes only when reachable; a **must not** passes when
   unreachable or filtered. The distinction between the two is kept,
   because a filtered result shows a firewall rule did the blocking.
3. Remove the subinterface, release the lease, move to the next.

A result that contradicts the matrix is drift and an event
([06](06-sites-and-declared-state.md), [07](07-events-and-alerts.md)).

**As built (Linux).** A site admin starts a run from the sentinel's page,
or approves Claude's proposal. It tries the VLANs the current declared
state names on one of the sentinel's trunk interfaces, as `stance.set`
carries them ([05](05-sentinel-protocol.md)), and lasts 5 to 20 minutes:
as long as its VLANs need unless given.

- **A VLAN** is made as a subinterface through netlink (`eth0.20`; a name
  too long for Linux becomes `vlan20.<parent>`). It gets an address by
  DHCP within 20 seconds, and the address and a default route go on at a
  metric no other route loses to, so only the run's own sockets, bound to
  that subinterface, use them. Then everything is taken down again,
  before the next VLAN. A subinterface of that name that already exists is
  left alone, and the VLAN is reported as not brought up.
- **A try** is a TCP connect for a target with a port, and one ICMP echo
  otherwise, with 5 seconds to answer. A host name is looked up through
  the VLAN's own DNS server. `vlan N` is VLAN N's declared gateway, or the
  one the run got on VLAN N if it has been there already; so declare the
  gateways, or a VLAN tried early can't try the ones after it. **The
  internet** is belfry itself, port 443: a sentinel contacts no one in a
  run that it doesn't already. An ICMP "destination unreachable" is told
  apart from silence because the sentinel pings over a raw socket
  (`CAP_NET_RAW`).
- **Results**: each VLAN is a `test` item of type `vlan`: the
  subinterface, its address, gateway, DNS servers and DHCP server, or the
  step it stopped at (`vlan`, `dhcp`) and why; and each try with its
  target, what was wanted (`must`, `must_not`), what it got, the address
  and port tried, the milliseconds, and whether it passed, or why it
  couldn't be made. A `test.finished` event sums it up: VLANs, how many
  didn't come up, and tries passed, failed and not made.
- The sentinel's own link, on the trunk's native VLAN, is never touched.

Linux makes VLAN subinterfaces with the `8021q` kernel module, which it
loads by itself when the first one is made. A run whose VLANs all fail at
`vlan` with "not supported" needs it loaded: `sudo modprobe 8021q`.

### Monitor

Monitor mode listens to everything on a channel, which includes neighbours.
So it records **metadata only**:

- counts by frame type and subtype, per BSSID;
- retry rates, signal of each BSSID's beacons, beacon intervals;
- deauthentication and disassociation frames with their reason codes;
- association and authentication attempts and their status codes;
- channel utilisation, estimated.

Client MAC addresses are **hashed** with a per-site secret before leaving
the sentinel, except the sentinel's own addresses and addresses the site
has declared ([06](06-sites-and-declared-state.md)). Payloads are never
read, never stored and never sent. Only on networks you control
([12](12-threat-model-and-privacy.md)).

## The LED

So that someone at the site can tell what the box is doing:

| LED | Means |
|---|---|
| steady green | passive, belfry reachable |
| slow amber | active stance running |
| fast amber | active stance about to end (last minute) |
| red | belfry unreachable on both the tailnet and the fallback for over 5 minutes |
| blue | not enrolled, or enrolling |

On a Pi this is the board's own LED or a small RGB LED on the GPIO header;
on other hardware, whatever the hardware profile names, or none.

**As built** (Linux):
- **Which light.** An RGB LED whose three LEDs a gpio-leds device tree
  overlay names `sentinel:red`, `sentinel:green` and `sentinel:blue`
  comes first. Otherwise the Pi's own two: the green activity LED (`ACT`,
  `led0` before the Pi 5) and the red power LED (`PWR`, `led1`). They
  show green, red, and amber as both lit, but no blue. A box with neither
  shows nothing, and says nothing about it.
- **The service takes the LEDs** from the kernel's own uses (the SD
  card's activity, power) while it runs, and gives each back the trigger
  it had when it stops, so a Pi's LEDs are its own again after `systemctl
  stop sentinel` or an uninstall. Writing them takes the udev rule
  `sentinel install` writes ([11](11-install-update-and-releases.md));
  without it the sentinel logs once that the LED can't be set.
- **Red** after 5 minutes without an answer from belfry. Until the
  tailnet comes there is one path to it, so that path failing is both
  failing. Red outranks a stance: the person at the box needs to know
  first that nothing reaches belfry.
- **Amber** blinks once every 2 seconds while an active stance runs, and
  4 times a second in its last minute; **green** is steady.
- **Blue** shows while `sudo sentinel enrol` runs, and stays if it fails,
  on an RGB LED only: the service runs only once enrolled, and a Pi's own
  LEDs, which have no blue, are left as the system sets them until then.
- **The console** names the colour on the sentinel's page, from its last
  batch, and the Switch stance page says what a stance will make it do
  ([09](09-the-admin-console.md)). Windows sentinels have none
  ([13](13-windows-sentinels.md)).

## Hardware

Several sentinels per site is normal: one on a trunk port in the network
cupboard, one on Wi-Fi in the far room, one for walkabouts.

| Profile | Hardware | Good for |
|---|---|---|
| **pi5** (first target) | Raspberry Pi 5, powered by PoE (through a third-party Pi 5 PoE+ HAT; the Pi 4's doesn't fit) or by its USB-C supply, connected by cable or by Wi-Fi ([05](05-sentinel-protocol.md), "The sentinel's own connection"); a USB Wi-Fi adapter that supports monitor mode and 6 GHz (for example one based on the MediaTek MT7921AU), the built-in Wi-Fi as a second radio | Everything: trunk port, Wi-Fi link, monitor on the USB radio |
| **pi5-portable** | The same, powered from a USB-C power bank | Walkabouts |
| **linux** | Any Linux box, arm64 or amd64, with whatever interfaces it has | Reusing an old laptop or mini PC; stances limited by its radios |
| **windows-dedicated** | A Windows mini PC or laptop given over to the job | Passive, connect, join loop, walkabout; no trunk port or monitor mode ([13](13-windows-sentinels.md)) |
| **windows-shared** | A Windows PC someone uses | Passive only, plus connect on a second, USB Wi-Fi adapter ([13](13-windows-sentinels.md)) |

The sentinel discovers what each interface can do (bands, monitor mode,
VLANs) and reports it ([05](05-sentinel-protocol.md), "What is sent").
belfry offers only the stances a sentinel can run.

## Running on the box

On Linux (Windows: [13](13-windows-sentinels.md)):

- **Root only for installing and removing it**, each a short step a
  person runs: `sentinel enrol`, which installs too (user, units, files,
  keys, and later joining the tailnet), `sentinel install` and `sentinel
  uninstall` ([11](11-install-update-and-releases.md)).
- **Afterwards, root only through the helper**: a root-owned systemd unit,
  started by a `.path` unit when the service drops an empty file named for
  a request in `/var/lib/sentinel/requests/`. It does a fixed set of
  things: `uninstall`, `disable` (stop, and don't start at boot) and, with
  self-update, `update`. It reads the file's name and never its contents,
  so nothing the service writes, and nothing belfry sends it, becomes an
  argument to a command run as root.
- **The service runs as its own user**, `sentinel`, with only the
  capabilities it needs (`CAP_NET_ADMIN`, `CAP_NET_RAW`); no root shell.
  systemd restarts it whenever it stops, however often, and starts it at
  boot once it is enrolled.
- Owns the Wi-Fi interfaces it is given. It drives `wpa_supplicant` itself, so
  nothing else (NetworkManager) may manage them.
- Keeps an outbox in SQLite and sends from it ([05](05-sentinel-protocol.md)).
- Updates itself ([11](11-install-update-and-releases.md)), but only while
  passive.

## Open questions

- Is the built-in Pi radio good enough for the link role, or should every
  pi5 carry two USB adapters?
- Should passive scans pause while signal is weak, so the sentinel doesn't
  add to a struggling link?
- Load-test target: is a peer sentinel enough, or does each site need a
  standing test server outside it?
- Walkabout power: a USB-C power bank big enough for a Pi 5 and two radios,
  or a profile with a smaller board (with fewer radios)?
- Which Pi 5 PoE+ HAT to recommend? Several third-party ones exist; the
  install page should name one that has been tried.
