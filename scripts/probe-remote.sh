#!/usr/bin/env bash
#
# What the hosting account offers belfry, as verdicts. Streamed to the
# server by `scripts/prod probe` (make prod-probe) and run there with
# `bash -s`; nothing is installed and nothing is left behind.
#
# It answers docs/02's open questions before milestone 1 deploys: does the
# account's Postgres allow declarative partitioning and an advisory lock,
# and what are its connection and disk limits? And, for later, can a
# process there reach Tailscale's control plane and send UDP (tsnet)?
#
# It prints NO hostname, account name, path or address: its output is meant
# to be pasted into a pull request or a session, and the repository is
# public (CLAUDE.md, "This repository is public"). A command whose error
# message could name the account (psql's does) has its error replaced by a
# sentence.
#
# DATABASE_URL, when the person's secrets.env has one, arrives as a variable
# assignment prepended to this script on standard input, never on a command
# line, where ps on a shared machine would show it.

set -uo pipefail

DATABASE_URL="${DATABASE_URL:-}"

say() { printf '%-28s %s\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }

echo "== the machine"
say "architecture" "$(uname -m)"
say "kernel" "$(uname -r)"
say "crontab" "$(have crontab && echo yes || echo NO)"
say "flock" "$(have flock && echo yes || echo NO)"
say "curl" "$(have curl && echo yes || echo NO)"

echo "== limits"
say "processes (ulimit -u)" "$(ulimit -u)"
say "open files (ulimit -n)" "$(ulimit -n)"
say "virtual memory (ulimit -v)" "$(ulimit -v)"
say "cpu time (ulimit -t)" "$(ulimit -t)"
say "home disk" "$(df -hP "$HOME" 2>/dev/null | awk 'NR == 2 { print $2 " total, " $4 " free" }')"
if have quota; then
	# Only the numbers: quota's own lines name the filesystem and the user.
	q="$(quota -s -w 2>/dev/null | awk 'NR > 2 && NF >= 4 { print $2 " used, quota " $3 ", limit " $4; exit }')"
	say "quota" "${q:-none reported}"
else
	say "quota" "no quota command"
fi

echo "== Postgres tools"
for tool in psql pg_dump pg_isready; do
	if have "$tool"; then
		say "$tool" "$("$tool" --version 2>/dev/null | head -n1 | awk '{ print $NF }')"
	else
		say "$tool" "NOT INSTALLED"
	fi
done

if have pg_isready; then
	if pg_isready -q -t 5 2>/dev/null; then
		say "local server (socket)" "answers"
	elif pg_isready -q -t 5 -h 127.0.0.1 2>/dev/null; then
		say "local server (127.0.0.1)" "answers"
	else
		say "local server" "no answer on the default socket or 127.0.0.1"
	fi
fi

echo "== the database"
if [ -z "$DATABASE_URL" ]; then
	say "DATABASE_URL" "not in secrets.env; create belfry's database in the panel, add it, and run this again"
elif ! have psql; then
	say "DATABASE_URL" "set, but there is no psql here to try it with"
else
	# q runs one SQL statement and prints its single value; on failure it
	# prints FAILED, never psql's message, which names the account.
	q() { psql "$DATABASE_URL" -XAtq -v ON_ERROR_STOP=1 -c "$1" 2>/dev/null || echo FAILED; }

	if [ "$(q 'select 1')" != 1 ]; then
		say "connect" "FAILED (the error is not shown, because it names the account)"
	else
		say "connect" "yes"
		say "server version" "$(q 'show server_version')"
		say "max_connections" "$(q 'show max_connections')"
		say "database size" "$(q 'select pg_size_pretty(pg_database_size(current_database()))')"
		say "can create a schema" "$(q 'select has_database_privilege(current_database(), '\''CREATE'\'')')"
		say "advisory lock" "$(q 'select pg_try_advisory_lock(727272) and pg_advisory_unlock(727272)')"

		# Declarative partitioning, the way docs/02 uses it: a table
		# partitioned by month, one partition, a row routed into it. All in
		# a transaction that is rolled back, so nothing is left behind even
		# when a step fails.
		part="$(psql "$DATABASE_URL" -XAtq -v ON_ERROR_STOP=1 2>/dev/null <<'SQL' || echo FAILED
begin;
create schema belfry_probe;
create table belfry_probe.obs (at timestamptz not null, v int) partition by range (at);
create table belfry_probe.obs_2026_11 partition of belfry_probe.obs
	for values from ('2026-11-01') to ('2026-12-01');
insert into belfry_probe.obs values ('2026-11-15', 1);
select count(*) from belfry_probe.obs_2026_11;
rollback;
SQL
)"
		case "$part" in
		1) say "monthly partitioning" "yes" ;;
		*) say "monthly partitioning" "FAILED" ;;
		esac
	fi
fi

echo "== the network, for later (tsnet, milestone 2)"
# PROBE_SKIP_NETWORK is for scripts/prod-probe-test.sh, which runs this
# script locally and must not depend on the internet.
if [ -n "${PROBE_SKIP_NETWORK:-}" ]; then
	say "network" "skipped"
	exit 0
fi
reach() {
	local code
	code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null)" || code=""
	if [ -n "$code" ] && [ "$code" != 000 ]; then echo "reachable (HTTP $code)"; else echo "NOT reachable"; fi
}
say "github.com (releases)" "$(reach https://github.com/)"
say "Tailscale control plane" "$(reach https://controlplane.tailscale.com/key?v=71)"

# UDP is what tsnet would like for direct WireGuard; without it, it falls
# back to Tailscale's relays over HTTPS (docs/02). One STUN binding request
# tells the two apart; it needs python3, which shared hosts usually have.
if have python3; then
	udp="$(python3 -I - <<'PY' 2>/dev/null || echo "NOT answered"
import os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
req = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + os.urandom(12)
try:
    s.sendto(req, ("stun.l.google.com", 19302))
    data, _ = s.recvfrom(2048)
    print("answered" if data[:2] == b"\x01\x01" else "odd answer")
except Exception:
    print("NOT answered")
PY
)"
	say "outbound UDP (STUN)" "$udp"
else
	say "outbound UDP (STUN)" "unknown: no python3"
fi
