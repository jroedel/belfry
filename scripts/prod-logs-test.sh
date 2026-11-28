#!/usr/bin/env bash
#
# scripts/prod logs, against a stub ssh that only records what it was asked
# to run. Agents may run make prod-logs, so LINES must not be a way to send
# the server any other command.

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
cat >"$tmp/bin/ssh" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\${@: -1}" >"$tmp/remote"
STUB
chmod 755 "$tmp/bin/ssh"

cat >"$tmp/secrets.env" <<'ENV'
DEPLOY_SSH_HOST=host.example.invalid
DEPLOY_SSH_USER=loguser
DEPLOY_SSH_PORT=2222
APP_DIR=belfry
ENV
chmod 600 "$tmp/secrets.env"

logs() {
	rm -f "$tmp/remote"
	(cd "$repo_root" && SECRETS_ENV="$tmp/secrets.env" PATH="$tmp/bin:$PATH" "$@" scripts/prod logs) >"$tmp/out" 2>&1
}

if logs env -u LINES && grep -qx "tail -n 60 'belfry/belfry.log'" "$tmp/remote"; then
	pass "no LINES shows the last 60"
else
	nope "no LINES sent: $(cat "$tmp/remote" 2>/dev/null) ($(cat "$tmp/out"))"
fi

if logs env LINES=200 && grep -qx "tail -n 200 'belfry/belfry.log'" "$tmp/remote"; then
	pass "LINES=200 shows the last 200"
else
	nope "LINES=200 sent: $(cat "$tmp/remote" 2>/dev/null) ($(cat "$tmp/out"))"
fi

# shellcheck disable=SC2016 # $(id) is meant literally: it must not run
for bad in "1; touch pwned" '$(id)' '1 && id' "0" "10000" "-5" "1
id"; do
	if logs env LINES="$bad"; then
		nope "LINES=$(printf %q "$bad") was accepted"
	elif [ -e "$tmp/remote" ]; then
		nope "LINES=$(printf %q "$bad") reached ssh: $(cat "$tmp/remote")"
	else
		pass "LINES=$(printf %q "$bad") is refused before ssh"
	fi
done

if [ "$failures" -gt 0 ]; then
	echo "$failures prod-logs tests failed"
	exit 1
fi
echo "prod-logs: all cases pass"
