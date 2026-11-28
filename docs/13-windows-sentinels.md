# 13 — Windows sentinels

A sentinel can also be a Windows PC: a mini PC or an old laptop handed over
to the job, or a PC someone already uses every day. It is the same program
built for Windows, speaking the same protocol to belfry
([05](05-sentinel-protocol.md)). What differs is how it reads the radio,
where it keeps its key, how it runs, how it updates, and what it can do.

## Two kinds of Windows sentinel

The difference that matters most on Windows is not the operating system but
whether someone is using the machine.

| Kind | Example | Stances |
|---|---|---|
| **dedicated** | A mini PC in the office cupboard, an old laptop on a shelf in the far room | passive, connect, join loop, walkabout (laptop) |
| **shared** | The parish office PC, a resident's desktop | **passive only**, plus connect on a second, USB Wi-Fi adapter that the PC itself doesn't use |

The admin chooses the kind when asking for the enrolment code, as the
hardware profile (`windows-dedicated` or `windows-shared`,
[04](04-the-sentinel.md)), and nowhere else. On a shared
PC, changing its Wi-Fi would cut off the person at the keyboard, so belfry
never offers a stance that touches the PC's own connection, and the
sentinel refuses one if it arrives.

## What it can do, compared with Linux

| | Linux (Pi) | Windows |
|---|---|---|
| Link state: network, BSSID, band, channel, signal, rates | nl80211, netlink | Native Wifi API (`wlanapi.dll`: `WlanQueryInterface`), interface counters (`GetIfEntry2`) |
| Retries, beacon loss, noise | yes | retries and failed acknowledgements from `WlanQueryInterface`'s statistics, where the driver fills them in; no beacon loss or noise |
| Join phases | `wpa_supplicant`'s control socket: every step, with timings and reason codes | `WlanRegisterNotification` (connection start, complete, failed, disconnected, roamed, with reason codes) and the WLAN AutoConfig event log. Coarser: no per-handshake-message timing |
| Probes: gateway, DNS, DoT, HTTP, NTP | yes | yes, the same Go code |
| Scan, with each access point's capabilities | nl80211 | `WlanScan` and `WlanGetNetworkBssList`, which returns each access point's information elements, so the same parser finds security, fast roaming and PMF |
| Port listen: BPDUs, LLDP, DHCP offers | raw socket | **no**, in the first version. It would need Npcap, whose free licence allows only a few installs and isn't meant for organisations ([14](14-later.md)) |
| Logs | journal: kernel, driver, supplicant, DHCP | event log channels: WLAN AutoConfig, DHCP client, NCSI (Windows' own connectivity check), and the System log's lines from the network drivers |
| Connect a different way | Ethernet or Wi-Fi; network, band, access point, security, fast roaming, PMF, MAC randomisation | Ethernet or Wi-Fi; network, band and access point (by asking for specific BSSIDs), security. Fast roaming and PMF only as far as a Wi-Fi profile and the driver allow; to be confirmed per driver |
| Trunk port and segmentation | yes | **no**; VLANs on Windows depend on the network card's driver |
| Monitor mode | yes, with a capable adapter | **no** |
| Walkabout | pi5-portable | a laptop |
| LED | yes | none; the console shows the stance |

belfry offers a Windows sentinel only what it reports it can do
([04](04-the-sentinel.md), "Hardware").

**How it connects a different way.** The sentinel builds a **temporary
Wi-Fi profile** in memory and passes it to `WlanConnect`, with the BSSIDs to
use when a band or an access point is asked for. The profile is never saved
in Windows' list of networks, so the password goes when the stance ends,
as on Linux ([05](05-sentinel-protocol.md), "Credentials").

## The tailnet: built in, not installed

On Linux the sentinel uses the ordinary `tailscaled`. On Windows it embeds
Tailscale in the program itself (`tsnet`, as belfry does), for two reasons:

- **A PC may already be on a tailnet.** The Windows Tailscale client joins
  one tailnet at a time; a PC on its owner's own tailnet couldn't also join
  belfry's. An embedded node sits beside it without disturbing it.
- **One less thing to install.** The sentinel is then a single program.

What the embedded node can't do is offer Tailscale SSH, which Windows doesn't
offer either. Remote access is therefore different (below).

## Running on the machine

- **A Windows service** (`belfry-sentinel`), started at boot, set to restart
  itself if it fails. It runs as `LocalSystem` because changing Wi-Fi
  connections needs it. Whether a less privileged account would do is an
  open question.
- **Program** in `C:\Program Files\belfry-sentinel\`; **data** (the SQLite
  outbox, the embedded node's state, settings) in
  `C:\ProgramData\belfry-sentinel\`, readable only by SYSTEM and
  Administrators.
- **Its keys** are kept encrypted with **DPAPI**, Windows' own protection
  for stored secrets, scoped to the machine, in a file only SYSTEM can read.
  Machine-scoped DPAPI lets any program on the PC decrypt the file if it can
  read it, so the file's permissions are the real protection, as the
  same SD card is on a Pi ([05](05-sentinel-protocol.md)). It sits behind
  the same `foundation/keyring`.
- **amd64 and arm64**, built with no CGO, like the rest. The SQLite library
  (`modernc.org/sqlite`) supports both.
- **Its passive cadences are the same**. On a shared PC, scans use the list
  Windows already keeps from its own scans wherever that is recent enough,
  and ask for a new scan only when it isn't.

## Installing

In an elevated PowerShell:

1. Download `sentinel-windows-amd64.exe` (or `-arm64`), `SHA256SUMS` and
   `SHA256SUMS.sig` from the latest GitHub release.
2. Verify the signature with Windows' own `ssh-keygen` and compare the hash
   (`Get-FileHash`), as on Linux ([11](11-install-update-and-releases.md),
   "Verifying a release by hand"). belfry's install page gives the whole
   step as one command, which refuses on a mismatch.
3. `.\sentinel.exe install`: copies itself into place, sets the folders'
   permissions, and registers the service, with recovery set to restart it
   on any failure, including a clean exit with an error code.
4. `sentinel.exe enrol XXXX-XXXX`, with the code from the console. As on
   Linux, belfry's address is built in ([05](05-sentinel-protocol.md),
   "Enrolment"). Whether the PC is **dedicated** or **shared** comes from the
   hardware profile chosen with the code, so it is decided once, in the
   console. Enrolment stores the keys and starts the service.

`sentinel.exe uninstall` removes the service, the folders and the node from
the tailnet.

## Updating itself

The steps are Linux's ([11](11-install-update-and-releases.md)), with the
differences Windows forces:

- **The swap**: Windows lets a running program be renamed but not replaced,
  so the two renames work as they do on Linux (`sentinel.exe` →
  `sentinel.old.exe`, `sentinel.new.exe` → `sentinel.exe`).
- **The restart**: the service exits with an error code, and Windows'
  service recovery starts the new program. Recovery acts on a clean exit
  with an error code only because install turned on the setting for it
  (`FailureActionsOnNonCrashFailures`).
- **The rollback watchdog**: before the restart, the old program schedules a
  one-time task for three minutes later that swaps back unless the new
  program has written that it reached belfry.
- **Defender and SmartScreen**: an unsigned service that downloads and runs
  programs can look like malware. Signing the Windows binaries
  (Authenticode) avoids it, at a yearly cost; see the open questions.

## Remote access

With no Tailscale SSH, a shell on a Windows sentinel comes through
**Windows' own OpenSSH server**, reached only through the sentinel's
embedded node and only for the length of a granted session:

1. An admin grants a session as on Linux ([10](10-remote-access.md)).
2. belfry sends the sentinel the grant: the person's Tailscale identity and
   the end time.
3. The sentinel's embedded node listens on the tailnet's port 22 **only
   while the grant lasts**, accepts connections only from that person's
   devices, and forwards them to OpenSSH on the loopback address.
4. At the end time the sentinel stops listening, whether belfry says so or
   not. belfry's sweep removes the grant as it does on Linux.

The person signs in to OpenSSH with a Windows account set up for it, with a
key. This is a weaker gate than Tailscale's check mode, because the Windows
account is a second credential to look after. It is offered only on
dedicated sentinels; a shared PC has its own owner and its own ways in.

## What Windows adds to the threat model

- **Someone else's machine.** On a shared PC, anyone who is an administrator
  there can read the sentinel's key and its outbox. The key is still useless
  without the sentinel's tailnet node, and the outbox holds only what the
  sentinel saw ([12](12-threat-model-and-privacy.md)).
- **A second way in.** OpenSSH on a dedicated sentinel is reachable only
  through the embedded node during a grant. When the sentinel isn't running,
  nothing on the tailnet reaches port 22.
- **The PC's own traffic is not the sentinel's.** The sentinel reports only
  its own probes and the radio's state. It never reads the PC's other
  traffic, browser or files.

## Open questions

- Can the service run as a less privileged account (a virtual service
  account with the WLAN permissions), rather than `LocalSystem`?
- Which Wi-Fi profile settings and drivers allow turning fast roaming and
  PMF off per connection? If none do reliably, a Windows sentinel can't
  repeat a fast-roaming-off rejoin, and a Linux sentinel must.
- Authenticode signing for the Windows binaries: a certificate, a signing
  service, or unsigned with instructions to allow it in Defender?
- Should a shared PC show a notification to the person at the keyboard
  while a stance runs on its second adapter, or is the console enough?
- Is OpenSSH the right remote access for dedicated Windows sentinels, or is
  Remote Desktop through the same forwarding more useful there?
