#!/usr/bin/env bash
#
# scripts/prod probe, against a stub ssh that runs what it is sent here, on
# this machine. It checks the promise the probe makes: it runs, every
# section reports, and nothing that names the account or the database
# credentials appears in its output or on the ssh command line.

set -uo pipefail

repo_root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

failures=0
pass() { printf 'ok    %s\n' "$*"; }
nope() {
	printf 'FAIL  %s\n' "$*"
	failures=$((failures + 1))
}

mkdir -p "$tmp/bin"
# The stub records its arguments, drops ssh's own options and the
# destination, and runs the remaining command (bash -s) locally.
cat >"$tmp/bin/ssh" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >"$tmp/ssh-argv"
while [ \$# -gt 0 ]; do
	case "\$1" in
	-o | -p) shift 2 ;;
	-*) shift ;;
	*@*) shift; break ;;
	*) break ;;
	esac
done
exec "\$@"
STUB
chmod 755 "$tmp/bin/ssh"

cat >"$tmp/secrets.env" <<'ENV'
DEPLOY_SSH_HOST=host.example.invalid
DEPLOY_SSH_USER=probeuser
DEPLOY_SSH_PORT=2222
DATABASE_URL=postgres://probeuser:SECRETPW@127.0.0.1:1/nodb
ENV
chmod 600 "$tmp/secrets.env"

if (cd "$repo_root" && SECRETS_ENV="$tmp/secrets.env" PROBE_SKIP_NETWORK=1 PATH="$tmp/bin:$PATH" \
	scripts/prod probe) >"$tmp/out" 2>&1; then
	pass "the probe runs to the end"
else
	nope "the probe failed: $(cat "$tmp/out")"
fi

for section in "== the machine" "== limits" "== Postgres tools" "== the database" "== the network"; do
	if grep -qF "$section" "$tmp/out"; then pass "reports \"$section\""; else nope "no \"$section\" section"; fi
done

for secret in SECRETPW probeuser host.example.invalid "$(hostname)" "$HOME"; do
	if grep -qF -- "$secret" "$tmp/out"; then nope "the output shows \"$secret\""; else pass "the output does not show \"$secret\""; fi
done

if grep -qF SECRETPW "$tmp/ssh-argv"; then nope "DATABASE_URL is on the ssh command line"; else pass "DATABASE_URL travels on stdin, not on the command line"; fi

if [ "$failures" -gt 0 ]; then
	echo "$failures prod-probe tests failed"
	exit 1
fi
echo "prod-probe: all cases pass"
