#!/usr/bin/env bash
#
# scripts/secrets render, against a throwaway secrets.env: the config.toml it
# would install loads in the real binary's config reader, even when the
# database password holds the characters that end a TOML string.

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

cat >"$tmp/secrets.env" <<'ENV'
APP_PORT=8470
APP_HOST=belfry.example.org
DATABASE_URL=postgres://u:pa"ss\word@db.example.org/belfry
SMTP_HOST=mail.example.org
SMTP_PORT=587
SMTP_USER=belfry@example.org
SMTP_PASSWORD=mail"pass\word
MAIL_FROM=belfry@example.org
BOOTSTRAP_SECRET=boot"strap
ENV
chmod 600 "$tmp/secrets.env"

if (cd "$repo_root" && SECRETS_ENV="$tmp/secrets.env" scripts/secrets render) >"$tmp/config.toml" 2>"$tmp/err"; then
	pass "render writes a config"
else
	nope "render: $(cat "$tmp/err")"
fi

# The binary's own reader is the judge. It will refuse to reach the database,
# which is invented; what matters is that it read the file first.
(cd "$repo_root" && go build -o "$tmp/belfry" ./cmd/belfry) || exit 1
"$tmp/belfry" -config "$tmp/config.toml" -check >"$tmp/check" 2>&1
if grep -q '^listening on   127.0.0.1:8470$' "$tmp/check" && grep -q '^public address https://belfry.example.org$' "$tmp/check"; then
	pass "belfry reads the rendered config, quotes and backslashes included"
else
	nope "belfry -check on the rendered config: $(cat "$tmp/check")"
fi

for secret in 'pa"ss' 'mail"pass' 'boot"strap'; do
	if grep -qF "$secret" "$tmp/check"; then nope "-check shows $secret"; else pass "-check does not show $secret"; fi
done

if [ "$failures" -gt 0 ]; then
	echo "$failures secrets-render tests failed"
	exit 1
fi
echo "secrets-render: all cases pass"
