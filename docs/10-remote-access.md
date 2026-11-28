# 10 — Remote access

Tailscale is how belfry reaches its sentinels, and how people reach the
sites when something needs a closer look.

## The tailnet

One tailnet holds:

| Node | Tags | How it joins |
|---|---|---|
| belfry | `tag:belfry` | tsnet, embedded in the binary, with its own auth key set by an owner at install |
| each sentinel | `tag:sentinel`, `tag:site-<id>` | a single-use auth key minted by belfry at enrolment ([05](05-sentinel-protocol.md)) |
| admins' own devices | (their user identity) | invited to belfry's tailnet as users, from Tailscale's admin console. A device is on one tailnet at a time, but the Tailscale app keeps several accounts and switches between them, so an admin switches to belfry's tailnet for a session |

**Tags belong to belfry.** The policy's `tagOwners` makes belfry's API
credential the owner of `tag:belfry`, `tag:sentinel` and every
`tag:site-<id>`. When a site is created, belfry adds its tag to the rules
it owns (below), so it can mint enrolment keys for that site.

The tailnet's policy (ACLs) says, at rest:

- sentinels may reach belfry's sentinel endpoint, and nothing else on the
  tailnet;
- belfry may reach nothing on the sentinels (it never dials them);
- admins' devices may reach belfry's console over the tailnet (optional; it
  is also public);
- **nobody** may SSH into a sentinel, except through a session granted as
  below.

Windows sentinels have no Tailscale SSH; their sessions go through the
sentinel's embedded node to Windows' own OpenSSH server, granted the same
way ([13](13-windows-sentinels.md)).

Sentinels are **not** subnet routers and don't advertise their site's
networks to the tailnet. A site's network is reachable from the tailnet only
through an SSH session to its sentinel.

## SSH sessions, granted and taken back

Some tests need a shell: a packet capture, a one-off `iw` command, a tool
belfry doesn't have. SSH is handed over **for a time, to a person**:

1. **A site admin asks** on the sentinel's page: *Open SSH*, for whom (themselves
   or another admin of the site), for how long (15 minutes to 8 hours), and
   why. Claude cannot ask for this ([08](08-claude-and-mcp.md)).
2. **belfry grants it** by adding a rule to the tailnet's SSH policy through
   the Tailscale API: that person's Tailscale identity may SSH to that
   sentinel's node as the `sentinel-ssh` user, in **check** mode (the person
   re-authenticates with Tailscale when connecting). The rule carries a
   comment with the session id and its end time.
3. **The person connects** with `tailscale ssh sentinel-ssh@sentinel-<site>-<name>`.
   Tailscale records the connection on its side; belfry records the grant.
4. **belfry takes it back** at the end time (or when an admin presses
   *Close now*) by removing the rule. A sweep every minute removes any
   expired rule it finds, including ones left behind by a crash.

- `sentinel-ssh` is an ordinary user on the box, in a group that can read
  the journal and run a short, fixed list of network tools with the needed
  capabilities. It is not root. An admin who needs root sets it up on the box
  in person.
- If Claude needs a shell for its work, the person runs Claude on a device
  of theirs that is on the tailnet. The session is granted to *that person*,
  and Claude uses it as them, which is what the audit shows.
- While a session is open, the sentinel's page and the site's page say so,
  with the person and the end time.

**Every grant, close and expiry is audited** ([03](03-sign-in-roles-and-audit.md)).

## The Tailscale credentials belfry holds

To mint enrolment keys and edit SSH rules, belfry holds a **Tailscale API
credential** (an OAuth client limited to the scopes for auth keys, devices
and the policy file). That credential can edit the whole tailnet policy,
which makes it belfry's most sensitive secret:

- it lives only in belfry's runtime secrets, sent by a person straight
  to the server, never through GitHub ([11](11-install-update-and-releases.md));
- belfry edits only the rules it owns, marked by a comment prefix, and
  refuses to save a policy if anything outside its rules would change;
- the tailnet should be **belfry's own**, not shared with unrelated devices,
  so the blast radius is the sites ([12](12-threat-model-and-privacy.md)).

## Open questions

- Is editing the policy file the best way to grant SSH, or can Tailscale's
  device-posture or "access request" features time-box it more narrowly?
  Check the current Tailscale API before milestone 9.
- Should a session be allowed to the site's network beyond the sentinel
  (a SOCKS proxy through it), for reaching a device's web page? That widens
  access a great deal; for now, no.
- One tailnet for all sites, or one per site? One is simpler; per-site
  tailnets would limit each site admin's Tailscale reach to their own
  site.
