#!/usr/bin/env bash
#
# Every make target that reaches the server, GitHub's secrets or the release
# key is denied to agents in .claude/settings.json, except the few CLAUDE.md
# section 6 lets them run. A deny is a list of names, not one wildcard, since
# make prod-logs is allowed; so a new target would be open to agents unless
# it is added to the list. This fails until it is.

set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1

failures=0
pass() { printf 'ok    %s\n' "$*"; }
nope() {
	printf 'FAIL  %s\n' "$*"
	failures=$((failures + 1))
}

# What an agent may run among these targets: local checks and builds, and
# reading the server's log.
agents_may=(prod-logs secrets-check secrets-template-check release release-all)

# The deny rules for make, each as a glob: "Bash(make prod-install*)"
# becomes "make prod-install*".
mapfile -t denies < <(jq -r '.permissions.deny[]' .claude/settings.json | sed -nE 's/^Bash\((make .*)\)$/\1/p')
[ "${#denies[@]}" -gt 5 ] || nope "found only ${#denies[@]} make deny rules; is .claude/settings.json readable?"

denied() {
	local cmd="make $1" pattern
	for pattern in "${denies[@]}"; do
		# shellcheck disable=SC2053 # the pattern is a glob on purpose
		[[ "$cmd" == $pattern ]] && return 0
	done
	return 1
}

mapfile -t targets < <(grep -oE '^(prod|deploy|secrets|release)[a-z-]*:' Makefile | tr -d ':' | sort -u)
[ "${#targets[@]}" -gt 5 ] || nope "found only ${#targets[@]} targets in the Makefile; the pattern is wrong"

for t in "${targets[@]}"; do
	allowed=false
	for a in "${agents_may[@]}"; do [ "$t" = "$a" ] && allowed=true; done

	if $allowed; then
		if denied "$t"; then nope "make $t is denied, but agents may run it"; else pass "make $t is open to agents"; fi
	else
		if denied "$t"; then pass "make $t is denied to agents"; else nope "make $t is not denied to agents: add \"Bash(make $t*)\" to .claude/settings.json"; fi
	fi
done

if [ "$failures" -gt 0 ]; then
	echo "$failures agent-permissions tests failed"
	exit 1
fi
echo "agent-permissions: all cases pass"
