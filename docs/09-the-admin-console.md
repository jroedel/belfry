# 09 — The admin console

The console is where people sign in, see their sites, decide, and keep
things in order. Analysis mostly happens with Claude ([08](08-claude-and-mcp.md));
the console is for seeing at a glance, approving, and doing what only a
person may do. It is server-rendered HTML from Go templates, with as little JavaScript as
possible, and works on a phone as well as a laptop.

## The screens

| Screen | Shows | Does |
|---|---|---|
| **Sign in** | Email, then the code; or a passkey | [03](03-sign-in-roles-and-audit.md) |
| **Sites** | Each of the person's sites: sentinels up/total, open alerts, open drift, any active stance | Create a site (owners) |
| **Site** | Its sentinels with current link, stance and LED colour, and who started any active stance (a person, an approval, or Claude on someone's behalf); open alerts; open drift; the proposals inbox; the last day's notable events | Add a sentinel (enrolment code, with its hardware profile, and for Windows whether it is dedicated or shared); acknowledge alerts; open the declared state |
| **Sentinel** | What its LED shows, in words, from its last batch; what each interface can do (Wi-Fi bands, monitor mode, VLANs); each interface's current link; what each wired port heard in its newest minute (BPDUs and their root bridge, the LLDP neighbour, DHCP servers, IPv6 routers); a timeline (signal, probe times, gateway latency, with link changes and events marked); recent log lines; the latest scan; its tests; its identity hints; its version | Switch stance; stop the active stance; open an SSH session ([10](10-remote-access.md)); retire it |
| **Switch stance** | The stances this sentinel can run, each with its parameters and a duration | Start it now (site admin); the LED colour it will show is said up front |
| **Walkabout** | Made for a phone: the live signal, band and BSSID, updated every few seconds; big buttons for the site's places; *add a place* | Tag "now in: kitchen"; end the walkabout |
| **Test run** | Parameters, results, samples; for a walkabout, a table and a chart by place | |
| **Proposals** | Each proposal: who proposed it (Claude on behalf of whom), the reasoning, the expected effect, the parameters | Approve (optionally editing duration and parameters), decline with a note; supply a network credential if asked |
| **Declared state** | The current version; the draft waiting for approval, with its findings and what it changes; the versions before, each with what changed | Draft it from the last week of reports (offered on the site page after a day); edit the draft (a form: each sentinel's place, links, networks, neighbours, thresholds); approve it with a note, ticking that the site's admins are authorised to test the networks it declares; discard it |
| **Drift** | Each open drift (sentinel, item and field, what is declared, what was reported, since when), then what cleared in the last 30 days and why | None: drift clears when the network or the declared state changes |
| **Alerts** | Open and recent alerts and their history | Acknowledge; edit the site's rules; subscribe and set quiet hours |
| **People** | Who has access to the site and with what role; their MCP keys (for themselves) | Invite by email; change a role; remove; revoke one's own keys |
| **Audit** | The site's audit log, newest first, filterable by person, verb and object | |
| **Settings** | Probe targets, time zone, places, saved Wi-Fi passwords (names only, never shown again), whether Claude may change how sentinels connect and run join loops | Type a declared network's password once, replace or remove it ([05](05-sentinel-protocol.md)); turn Claude's direct switching off or on |

**Updates**, on the Site screen: whether the site's sentinels are held at a
version, and for an admin a field to hold them at one or lift the hold
([11](11-install-update-and-releases.md), step 3). Each sentinel's version
is in the sentinels table. On the Sentinel screen an admin can press
*Check for updates now*, which reaches it the next time it asks for
commands.

**Alerts**, as built ([07](07-events-and-alerts.md), "What belfry does
now"): the Sites list counts each site's open alerts and links to them. The
site page lists its open alerts, each with an *Acknowledge* button for an
admin. The Alerts screen at `/sites/<site>/alerts` lists every open alert
and those of the last 30 days, with who acknowledged each and when it
cleared. Below them are the site's rules: an admin turns each one off or on,
sets its minutes, or goes back to belfry's rules, and a viewer sees them as
a table.

**Stances**, as built so far: the site page shows each sentinel's stance
(passive, or the active one with its end and who started it). The sentinel
page shows the active stance with who started it, why, its end, and
whether the sentinel has started it yet; an admin's *Stop the stance*
returns it to passive within seconds. A sentinel whose last batch reports a
stance belfry doesn't have live is marked.

*Switch stance*, as built, offers **connect**, from a link on the sentinel
page for an admin (`/sites/<site>/sentinels/<sentinel>/connect`). It lists
the networks of the site's declared state that a sentinel can join (not
hidden, not enterprise); one with no saved password is shown but can't be
chosen, with a link to the passwords page. The form takes the radio (from
the interfaces the sentinel said are Wi-Fi, or any one to spare), band,
access points, security, fast roaming, PMF, MAC address, how long (5 to
240 minutes, 30 unless changed) and why. The rules are the ones Claude's
`connect_sentinel` meets ([08](08-claude-and-mcp.md)), less Claude's own,
and a choice they refuse shows their sentence. Starting it replaces any
running stance and returns to the sentinel page, where it shows as waiting
until the sentinel takes it up. On a sentinel with an LED, the page says
it blinks amber while the stance runs, fast in its last minute
([04](04-the-sentinel.md), "The LED").

**Claude's direct actions**, as built, are a setting on the site page,
under *Claude*: on by default, it says what Claude may do there, and an
admin turns it off or on. Turning it off is audited as `site.update`
(`claude_may_switch`); a stance Claude already started runs to its end,
and Claude may still stop it.

**Join loops and test runs**, as built: an admin's *Run a join loop…*
on the sentinel page opens a form with the network, the radio, one
setting or two to compare, how many joins and how far apart, and why;
starting it goes to the run's page, `/sites/<site>/runs/<run>`. That page
shows who started it and why, where it is up to, its summary per setting
once the sentinel sent it (how many got through, where the others failed,
the median of each phase), and every join with its access point, band,
phases and total. Joins appear as they arrive. The sentinel page lists its
ten newest runs.

**Proposals**, as built: the site page's *Proposals waiting* lists each
one waiting for a decision, by its effect, with who proposed it and until
when it waits. Its page, `/sites/<site>/proposals/<proposal>`, fits a
phone: the reasoning, the effect, what is proposed written out, and for an
admin *Approve* (with the duration to change, a note, and, where needed,
the network's password and the tick that the site's admins are authorised
to test a network the declared state doesn't name) and *Decline* with a
note. Approving goes to the sentinel's page, where the stance shows as
started by the approver (a walkabout goes to its own page); a proposed declared state goes to the declared
state, with its changes listed on the proposal's page, and asks for the
same tick as approving a draft. One another admin decided first, or that expired
or was overtaken, says so instead of applying.

**Wi-Fi passwords**, as built, are their own page,
`/sites/<site>/passwords`, linked from the site page: the saved networks by
name, with who set each and when; an admin saves one (network name and
password, typed once) or removes one. A password is never shown again.
Until belfry has a key to encrypt them, the page says so instead of
offering the form.

**Alert mail settings** are on the person's own page, `/me`: each site
they see, with its mail on or off (and whether that is the default for
their role), and one span of quiet hours. An alert email's acknowledge link
opens `/alerts/acknowledge`, which needs no sign-in: it shows the alert and
an *Acknowledge* button, and pressing the button acknowledges it
([07](07-events-and-alerts.md), "Email, as built").

Viewers see the same screens without the buttons.

## On a phone

The phone is the walkabout's remote and the approver's pocket:

- **Walkabout**: start it from the sentinel's page (or approve Claude's
  proposal), then the screen stays on the live view. Each tap on a place
  sends `place.tag` to the sentinel within seconds
  ([05](05-sentinel-protocol.md)) and is shown in the list of tags, which can
  be undone for a minute. Places can be added on the spot.

  **As built.** *Walk about…* on the sentinel's page asks for a radio and
  how long (10 to 60 minutes) and opens the walkabout's page,
  `/sites/<site>/runs/<run>`; approving Claude's proposal opens it too.
  While it runs, an admin sees a button for each of the site's places, a
  field to type another (*Add and tag* adds it to the site's places and
  taps it), and *End the walkabout*. Above them, refreshed every 3
  seconds: the place it is in now, the last sample's signal, band,
  channel, access point and rate, and the tags, newest first, each with
  *Undo* for its first minute. Below, as samples arrive and after it
  ends: a chart and a table by place. The chart draws, for each place in
  the order visited, a line from its weakest to its strongest sample and a
  dot at the median, on one axis from −90 to −30 dBm; hovering a place
  says its numbers. The table gives samples (and how many found no
  network), the median signal and its range, the median rate, retries,
  access points and bands. Samples stamped with an undone tag count for
  the place before it. **Viewers watch a walkabout but can't tap**: a tap
  changes what an admin's test records.
- **Segmentation**, as built: *Test segmentation…* on the sentinel's
  page lists the VLANs the declared state names on its trunks, with what
  each must and must not reach, and starts a run (a trunk, if it has
  more than one; how long; why). The run's page shows each VLAN as it
  arrives: its address, gateway, DNS and DHCP server, or why it didn't
  come up; and a table of its tries, each *as declared* or *not as
  declared*, or why it wasn't tried. What differs is on the drift page.
- **Places**, as built, are on the site's page: a list in the order they
  were added, which is the order of the walkabout's buttons. An admin adds
  several at once, separated by commas, or removes one; a name is up to 40
  characters, and a site has at most 60. Removing a place leaves past
  walkabouts as they were. Changes are audited as `site.update`.
- **Approvals**: the proposal page fits a phone: the reasoning, the effect,
  and the approve button, without scrolling through tables.
- **Alerts**: the alert email's link opens the event on a phone-friendly
  page.

## Live updates

The sentinel and walkabout pages refresh their live parts every few seconds,
using plain polling of small HTML fragments with no client framework. Nothing
else is live; a page shows the time it was rendered.

**As built.** One script, `/live.js`, does it: an element marked
`data-live="<path>"` has its contents replaced every 3 seconds (or
`data-every` seconds) by the fragment belfry answers at that path. It
doesn't ask while the tab is hidden, and keeps what it shows when an answer
isn't a fragment (signed out, an error). The Content-Security-Policy
allows scripts and fetches from belfry itself and nothing else: no inline
script, so nothing a sentinel heard can become one. The walkabout's page
uses it first; the sentinel page's live parts follow.

## Open questions

- Should a site have a simple floor plan (an uploaded image) so walkabout
  places can be placed on it? That belongs to [14](14-later.md) unless
  walkabouts prove it necessary.
- Does the console need a dark theme from the start, for phones at night?
