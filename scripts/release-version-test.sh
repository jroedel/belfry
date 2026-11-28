#!/usr/bin/env bash
#
# scripts/release-version: every rule it has, and every input it refuses.

set -uo pipefail

rv="$(git rev-parse --show-toplevel)/scripts/release-version"
failures=0

expect() {
	local want="$1" got
	shift
	got="$("$rv" "$@" 2>/dev/null)" || got="refused"
	if [ "$got" = "$want" ]; then
		printf 'ok    %s -> %s\n' "$*" "$got"
	else
		printf 'FAIL  %s -> %s, want %s\n' "$*" "$got" "$want"
		failures=$((failures + 1))
	fi
}

expect v0.1.0 "" patch
expect v0.1.0 "" minor
expect v0.3.2 v0.3.1 patch
expect v0.4.0 v0.3.1 minor
expect v1.0.0 v0.3.1 major
expect v1.10.0 v1.9.7 minor
expect v2.0.10 v2.0.9 patch
expect refused v0.3.1 bump
expect refused v0.3.1 ""
expect refused 0.3.1 patch
expect refused v0.3 patch
expect refused v0.3.1-rc1 patch
expect refused v01.2.3 patch
expect refused build-0123456789ab patch

if [ "$failures" -gt 0 ]; then
	echo "$failures release-version tests failed"
	exit 1
fi
echo "release-version: all cases pass"
