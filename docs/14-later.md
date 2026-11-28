# 14 — Later

What was considered and left out of the first version, and why. Each item
names what would bring it back.

## Reading controllers

belfry could poll each site's controller (clients, devices, events) with a
read-only account, and raise **controller-vs-edge** alerts on its own: the
controller says a client is connected, the sentinel sees no traffic.

Left out because Claude already reads controllers with its own tool and
correlates the two. Doing it in belfry would mean holding controller
credentials, following each vendor's API changes (older and newer API
generations behave differently), and duplicating history the controller
already keeps.

**Would come back** if alerts are needed while no one is asking Claude, and
a specific comparison proves worth automating.

## Changing network devices

Approved proposals change only sentinels and declared state. belfry could
apply approved changes to controllers (rename a client, change a Wi-Fi
setting) with a dry-run diff before approval.

**Would come back** only together with reading controllers, and only for a
short list of changes with a clear undo.

## Collecting from the network at large

A sentinel could receive the site's syslog, poll SNMP, or log into devices
to read their logs. That turns it from a client into a collector, with
device credentials on the box.

**Would come back** as a separate stance with its own threat model, if the
devices' own logs prove needed often enough that SSH sessions
([10](10-remote-access.md)) are too slow.

## Organisations above sites

Owners and per-site roles are enough for one deployment shared by a few
people. Several independent organisations sharing a belfry would need
tenants, their own owners, and separation in every query.

## More alert channels

Push (ntfy), SMS, chat. Email first.

## A screen on the sentinel

An e-ink or OLED screen showing the site, the stance, the time left and the
link status. The LED covers what a resident needs to know.

## Floor plans and heatmaps

Upload a floor plan, place walkabout places on it, draw signal heatmaps.
Walkabouts first, by place name; plans if the tables prove hard to read.

## Other sentinel platforms

macOS and Android phones as sentinels. Linux exposes everything (nl80211,
the supplicant, raw sockets); Windows exposes enough for passive and connect
([13](13-windows-sentinels.md)); macOS and Android each hide more of the
radio from programs.

## Watching the cable on Windows

BPDUs, LLDP and DHCP offers on a Windows sentinel's port need a packet
capture driver (Npcap), whose free licence allows only a few installs and
isn't meant for organisations; its paid licence is the alternative. Linux
sentinels do this without one.

**Would come back** if a site's only wired sentinel has to be a Windows PC.

## Other radios

Bluetooth, Thread, Zigbee: the home's other networks, which fail in their
own ways.

## Internet quality history

Regular speed tests to the internet, kept as long-term history for the
site's connection. Load tests inside the site come first.
