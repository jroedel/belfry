# 03 — Sign-in, roles and audit

## Signing in

People sign in with their **email address**:

1. They type their address. belfry emails a **six-digit code**, valid for ten
   minutes and good for one use. The page says the same thing whether or
   not the address has an account, so nobody can use it to learn who does.
2. They type the code. Five wrong codes end that attempt. Repeated requests
   for the same address, or from the same source, are slowed down:
   - only the newest code works;
   - an address is sent at most five codes an hour; after that the page reads
     the same and nothing is sent (`signin.throttled` in the security log);
   - a person may type ten wrong codes an hour across all their codes, after
     which no code works for them until the hour passes;
   - one source may post to the sign-in pages five times at once, then once
     every thirty seconds.
3. belfry starts a **session**: a 128-bit random secret in a cookie
   (`__Host-session`: `Secure`, `HttpOnly`, `SameSite=Lax`), stored hashed,
   lasting 30 days and renewed with use. A session used more than an hour
   after its last renewal is renewed for another 30 days, and its cookie's
   expiry with it. Signing out deletes it.

Writes to the console from another site are refused (`Sec-Fetch-Site`, or
`Origin` against the public address), which with `SameSite=Lax` is the
console's defence against cross-site requests.

Mail goes through the hosting account's authenticated mail relay, the one
drop-in forms uses. On a developer's machine, with no relay configured, the
message is written to belfry's log instead; belfry refuses that anywhere but
this machine.

**The first owner.** A fresh belfry has no people. Its configuration holds
a one-time **bootstrap secret**; whoever opens the console with it and signs
in with an email code becomes the first owner, and the secret stops working.
In practice:

1. `/bootstrap` asks for the secret, an email address and a name. It exists
   only while a secret is configured and nobody has claimed it; otherwise it
   is a 404.
2. With the right secret, belfry creates the person and emails them a code.
3. Signing in with that code claims the bootstrap: one row, inserted once,
   with an `owner.bootstrap` audit entry. From then on `/bootstrap` is a 404.

The claim waits for the code, so a mistyped address costs a second try,
not a database edit.

**Passkeys** come next (milestone 9). Once signed in with a code, a person can
add one or more passkeys (WebAuthn) and from then on sign in with a touch.
The email code always remains as the way back in. The library is an open
question below.

**Backup codes**: ten single-use codes, shown once, for when mail is down.
Not built yet; they follow the sign-in pull request.

There are no passwords.

## Roles

| Role | Scope | Can |
|---|---|---|
| **Owner** | the whole deployment | create and archive sites; make anyone a site admin or viewer anywhere; everything a site admin can do, at every site |
| **Site admin** | one site | everything at that site: enrol and retire sentinels; switch stances directly; open SSH sessions; approve or decline proposals; review and approve the declared state; set alert rules and recipients; invite people to the site as admins or viewers; read everything |
| **Viewer** | one site | read everything at that site; receive its alerts; nothing else |

- **Owner is a role of its own**, held across the whole deployment rather
  than at one site. The first owner is made by the bootstrap; nothing else
  makes an owner yet.
- A person can hold different roles at different sites, and holds at most
  one role at each.
- A site admin has **all the access** the owner has at that site. Sharing a
  site does not mean less trust, only more people, which is why the audit log
  matters.
- A person's access is given and taken away by an owner or a site admin of
  that site, and both are audited.
- **Inviting** someone: an admin types their email address and a role. belfry
  sends an email with a link (single use, 7 days). The person is created
  then, if new, so that they can be sent a sign-in code; with no role they
  see nothing. Following the link offers a code to the invited address, and
  accepting, signed in as that address, creates the membership. If they
  already hold a role at the site, the invitation's replaces it. An
  invitation can be withdrawn until it is used. A link that is used,
  withdrawn or expired says only that, whichever it was.
- **The last admin.** A site keeps at least one admin: a site admin can't
  demote or remove the site's last admin, themselves included, whether by
  changing the role or by accepting an invitation to a lesser one. An owner
  can, since an owner can always act at the site.
- Archiving a site (owners) takes it off every list and frees its name. Its
  memberships and audit entries stay.
- **A person's Tailscale login**, needed only to receive SSH sessions
  ([10](10-remote-access.md)), is set by the person on their own page and
  confirmed when they first connect to belfry's console over the tailnet,
  where belfry can see which Tailscale login is calling.
- **Claude** acts **on behalf of** the person whose MCP connection it uses,
  and sees exactly what that person may see. For a site admin it may change
  how a sentinel connects and run join loops, within tight limits, and
  propose everything else. For a viewer it only reads: a viewer's Claude can
  neither switch nor propose ([08](08-claude-and-mcp.md)).

## MCP authorization

belfry is its own OAuth 2.1
authorization server with PKCE. Clients identify themselves with a Client ID
Metadata Document, with no dynamic registration. A request to `/mcp` without a
key gets a 401, which starts the flow; the person signs in (code or passkey)
and approves the connection, and belfry issues a key bound to that person.

- Each key is named after the client and the person ("Claude, for admin A"),
  listed on the person's page (`/me`, reached by their name at the top of
  every page), and can be revoked there. The page says when each was made
  and last used.
- **A key can also be made by hand** on that page, for a client that takes
  a key rather than doing OAuth, such as Claude Code
  (`claude mcp add --transport http belfry https://<belfry>/mcp --header
  "Authorization: Bearer <key>"`). It is shown once and kept only as a
  hash. It is the same kind of key, with the same limits, named by the
  person.
- A key looks like `belfry_<id>.<secret>`, so one pasted where it
  shouldn't be is recognisable. It works until it is revoked; making and
  revoking one are audited (`key.create`, `key.revoke`).
- Every action through a key is audited as *Claude on behalf of admin A*.
- A key cannot approve, cannot open SSH sessions, cannot enrol a sentinel,
  and cannot change roles, whatever its person's role.

**The flow**, as an MCP client such as claude.ai meets it:

1. `/mcp` without a key answers 401 with `WWW-Authenticate: Bearer
   realm="belfry", resource_metadata="https://<belfry>/.well-known/oauth-protected-resource"`.
2. That document (RFC 9728; also at `…/oauth-protected-resource/mcp`)
   names the resource, `https://<belfry>/mcp`, and belfry as its
   authorization server, whose own document is at
   `/.well-known/oauth-authorization-server` (RFC 8414). Both, and the
   token endpoint, answer any origin, since no cookie is involved.
3. The client sends the person to `/oauth/authorize` with
   `response_type=code`, its `client_id` (the https URL of its Client ID
   Metadata Document), a `redirect_uri`, a PKCE `code_challenge` with
   `code_challenge_method=S256` (plain is refused), a `state`, and
   optionally `resource`, which must be belfry's `/mcp`.
4. belfry fetches the client's document: https only, at most 64 KB, five
   seconds, no redirects, and only from a public address, so a client
   can't make belfry reach inside a network. The document's `client_id`
   must be its own URL, the client must be public (no secret), and the
   `redirect_uri` must be one it lists exactly: https, or http on the
   loopback address for a desktop client. A loopback one matches on any
   port, as RFC 8252 (section 7.3) requires, because a desktop client
   listens on whichever port it gets: a document listing
   `http://localhost/callback` accepts `http://localhost:54321/callback`.
   Its scheme, host, path and query still match exactly, and the token
   request must repeat the same `redirect_uri`, port included. Until all
   that holds, belfry
   sends the client nothing and shows the person the problem instead.
5. The person signs in if they aren't, and sees which client asks (its
   name, and the host its document is on) and what it would get. On
   *Connect*, belfry redirects to the client with a `code`, the `state`
   and `iss`; on *Cancel*, with `error=access_denied`.
6. The client posts the code, its `client_id`, the `redirect_uri` and the
   PKCE `code_verifier` to `/oauth/token`, and gets the key as an
   `access_token` of type `Bearer`. A code lasts five minutes and works
   once: it is spent before it is checked, so one presented wrongly is
   gone too.
7. The key is named "<client>, for <person>", appears on the person's
   page with the client's URL, and is audited as `key.create` with the
   reason "approved through OAuth by <person>". It doesn't expire and has
   no refresh token: it works until it is revoked.

## The audit log

Every change is recorded in the **same transaction** as the change itself, so
there is never a change without its record nor a record without its change.


An entry holds:

- **who**: a person; *Claude on behalf of* a person; a sentinel (for what it
  does by itself, such as reverting a stance); or belfry itself (retention,
  expiring a session). The actor's label at the time (an email address, a
  sentinel's name) is kept with it, so an entry stays readable after its
  actor is gone;
- **what**: a verb from a fixed list (`owner.bootstrap`, `site.create`,
  `site.update`, `site.archive`, `membership.grant`, `membership.change`,
  `membership.revoke`, `invitation.create`, `invitation.withdraw`,
  `session.revoke`, `key.create`, `key.revoke`, `enrolment.code`, `sentinel.enrol`, `sentinel.retire`, `sentinel.uninstall`,
  `stance.switch`, `stance.stop`, `stance.revert`, `credential.set`,
  `credential.remove`, `proposal.create`, `proposal.approve`,
  `proposal.decline`, `proposal.expire` (by belfry), `ssh.grant`,
  `ssh.revoke`, `declared.approve`, `alert_rule.update`, `alert.acknowledge`). The list lives in
  `business/domain/auditbus`; a new kind of change adds its verb there;
- **which**: the site and the object;
- **before and after**, where something changed, as JSON;
- **why**: the reason given (a proposal's reasoning, the reason Claude gave
  for a direct switch, an admin's note);
- **when**, in UTC.

The log is append-only. Nothing in belfry edits or deletes an entry, and it is
kept for two years ([06](06-sites-and-declared-state.md), "Retention").
Admins and viewers of a site see that site's entries; owners see all of them.
Claude can read them too, which is how it answers "who changed this and why?".

**Reading what was seen is not audited** by default, only changes. Signing
in, signing out and failed sign-ins are recorded in a separate security
log, kept for a year. Each security event holds:

- the kind: `signin.requested`, `signin.ok`, `signin.failed`,
  `signin.throttled` or `signout`;
- the person, when the address belongs to one;
- the address that was tried, as typed;
- the source IP address;
- a short detail, such as "wrong code" or "code expired";
- when, in UTC.

Both logs live in Postgres with no foreign keys, so an entry outlives
whatever it names.

## Open questions

- Which WebAuthn library: `github.com/go-webauthn/webauthn` is the usual
  choice; check that its dependencies are few.
- How is a second owner made: by an owner on the console, or only by the
  operator? Until it is decided, the bootstrap makes the only owner.
