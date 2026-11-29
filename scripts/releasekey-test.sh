#!/usr/bin/env bash
#
# scripts/releasekey, against a throwaway secrets.env and allowed_signers.
#
# The real ssh-keygen does the signing and the checking, because the point is
# that a release this script signs is one a person can verify with the
# command docs/11 gives them. The last case runs that command as docs/11
# writes it, character for character, so a change to either side shows up
# here.

set -uo pipefail

repo_root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

export SECRETS_ENV="$tmp/secrets.env"
export ALLOWED_SIGNERS="$tmp/allowed_signers"
rk="$repo_root/scripts/releasekey"

failures=0
pass() { printf 'ok    %s\n' "$*"; }
nope() {
	printf 'FAIL  %s\n' "$*"
	failures=$((failures + 1))
}

: >"$SECRETS_ENV"
chmod 600 "$SECRETS_ENV"

if "$rk" keygen >"$tmp/out" 2>&1; then pass "keygen makes a key"; else nope "keygen: $(cat "$tmp/out")"; fi
if grep -q '^RELEASE_SIGNING_KEY_B64=..' "$SECRETS_ENV"; then pass "the private half is in secrets.env"; else nope "no private half in secrets.env"; fi
if grep -q '^release@belfry namespaces="belfry-release" ssh-ed25519 ' "$ALLOWED_SIGNERS"; then pass "allowed_signers names the principal and the namespace"; else nope "allowed_signers: $(cat "$ALLOWED_SIGNERS")"; fi

if "$rk" keygen >"$tmp/out" 2>&1; then nope "a second keygen replaced the key without FORCE"; else pass "a second keygen is refused without FORCE"; fi
if "$rk" check >"$tmp/out" 2>&1; then pass "check: secrets.env matches allowed_signers"; else nope "check: $(cat "$tmp/out")"; fi

key_b64="$(sed -n 's/^RELEASE_SIGNING_KEY_B64=//p' "$SECRETS_ENV")"

mkdir -p "$tmp/dist"
printf 'abc123  sentinel-linux-arm64\n' >"$tmp/dist/SHA256SUMS"

if RELEASE_SIGNING_KEY_B64="$key_b64" "$rk" sign "$tmp/dist/SHA256SUMS" >"$tmp/out" 2>&1; then pass "sign writes SHA256SUMS.sig"; else nope "sign: $(cat "$tmp/out")"; fi
if "$rk" verify "$tmp/dist/SHA256SUMS" >"$tmp/out" 2>&1; then pass "verify accepts it"; else nope "verify: $(cat "$tmp/out")"; fi

if RELEASE_SIGNING_KEY_B64="" "$rk" sign "$tmp/dist/SHA256SUMS" >"$tmp/out" 2>&1; then nope "sign worked with no key"; else pass "sign refuses with no key"; fi

cp "$tmp/dist/SHA256SUMS" "$tmp/SHA256SUMS.orig"
printf 'def456  sentinel-windows-amd64.exe\n' >>"$tmp/dist/SHA256SUMS"
if "$rk" verify "$tmp/dist/SHA256SUMS" >"$tmp/out" 2>&1; then nope "verify accepted a changed SHA256SUMS"; else pass "verify refuses a changed SHA256SUMS"; fi
cp "$tmp/SHA256SUMS.orig" "$tmp/dist/SHA256SUMS"

# Another key's signature, and a signature in another namespace: neither may
# pass for a release.
ssh-keygen -q -t ed25519 -N '' -C other -f "$tmp/other"
rm -f "$tmp/dist/SHA256SUMS.sig"
ssh-keygen -q -Y sign -f "$tmp/other" -n belfry-release "$tmp/dist/SHA256SUMS" 2>/dev/null
if "$rk" verify "$tmp/dist/SHA256SUMS" >"$tmp/out" 2>&1; then nope "verify accepted another key's signature"; else pass "verify refuses another key's signature"; fi

base64 -d <<<"$key_b64" >"$tmp/real"
chmod 600 "$tmp/real"
rm -f "$tmp/dist/SHA256SUMS.sig"
ssh-keygen -q -Y sign -f "$tmp/real" -n file "$tmp/dist/SHA256SUMS" 2>/dev/null
if "$rk" verify "$tmp/dist/SHA256SUMS" >"$tmp/out" 2>&1; then nope "verify accepted the release key's signature in another namespace"; else pass "verify refuses the release key outside its namespace"; fi

# docs/11's command, as a person would type it, in the folder they downloaded to.
RELEASE_SIGNING_KEY_B64="$key_b64" "$rk" sign "$tmp/dist/SHA256SUMS" >/dev/null 2>&1
cp "$ALLOWED_SIGNERS" "$tmp/dist/allowed_signers"
if (cd "$tmp/dist" && ssh-keygen -Y verify -f allowed_signers -I release@belfry -n belfry-release \
	-s SHA256SUMS.sig <SHA256SUMS) >"$tmp/out" 2>&1; then
	pass "docs/11's command verifies the release"
else
	nope "docs/11's command: $(cat "$tmp/out")"
fi

fp="$("$rk" fingerprint 2>&1)"
if [[ "$fp" == SHA256:* ]]; then pass "fingerprint: $fp"; else nope "fingerprint: $fp"; fi
if [ "$("$rk" key)" = "$(awk '{ print $4 }' "$ALLOWED_SIGNERS")" ]; then pass "key prints the public half's base64"; else nope "key: $("$rk" key)"; fi

# A stale allowed_signers is caught.
ssh-keygen -q -t ed25519 -N '' -C release@belfry -f "$tmp/stale"
printf 'release@belfry namespaces="belfry-release" %s\n' "$(cut -d' ' -f1,2 "$tmp/stale.pub")" >"$ALLOWED_SIGNERS"
if "$rk" check >"$tmp/out" 2>&1; then nope "check passed with a stale allowed_signers"; else pass "check catches a stale allowed_signers"; fi

# The release environment's branch rule, against a fake gh that answers as
# GitHub would for each setting. Nothing here reaches GitHub.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
case "$*" in
*deployment-branch-policies*) printf '%s\n' "$FAKE_NAMES" ;;
*environments/release*) printf '%s\n' "$FAKE_CUSTOM" ;;
*) exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
env_check() { PATH="$tmp/bin:$PATH" FAKE_CUSTOM="$1" FAKE_NAMES="$2" "$rk" environment >"$tmp/out" 2>&1; }

if env_check true main; then pass "environment: main only passes"; else nope "environment, main only: $(cat "$tmp/out")"; fi
if env_check false ""; then nope "environment passed with no branch rule"; else pass "environment refuses every branch, and says: $(grep -o 'Settings > Environments > release' "$tmp/out")"; fi
if env_check true "main release-*"; then nope "environment passed with a second branch rule"; else pass "environment refuses main plus another rule"; fi
if env_check true ""; then nope "environment passed with selected branches but none named"; else pass "environment refuses an empty selection"; fi

if [ "$failures" -gt 0 ]; then
	echo "$failures releasekey tests failed"
	exit 1
fi
echo "releasekey: all cases pass"
