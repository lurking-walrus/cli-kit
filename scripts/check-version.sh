#!/usr/bin/env bash
# Fails a pull request that changes shipped code without a new version and a
# changelog entry: merging it would release nothing.
#
#   bash scripts/check-version.sh <base-ref>
set -euo pipefail
# shellcheck source=scripts/version.sh
source "$(dirname "${BASH_SOURCE[0]}")/version.sh"

fail() {
	echo "::error::$1" >&2
	exit 1
}

base="$(git merge-base "${1:?usage: check-version.sh <base-ref>}" HEAD)"
old="$(git show "$base:CHANGELOG.md" 2>/dev/null | changelog_version)"
old="${old:-0.0.0}"
new="$(changelog_version <CHANGELOG.md)"
[ -n "$new" ] || fail "CHANGELOG.md has no '## [x.y.z]' section."

if [ "$new" = "$old" ]; then
	changed="$(shipped_changes "$base" HEAD)"
	[ -z "$changed" ] || fail "These change what apps build, but CHANGELOG.md is still at $old. Add a '## [x.y.z]' section: $(echo "$changed" | tr '\n' ' ')"
	echo "No shipped code changed: no new version needed."
	exit 0
fi

[ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -1)" = "$new" ] || fail "Version $new is lower than $old."
if git rev-parse -q --verify "refs/tags/v$new" >/dev/null; then
	fail "v$new is already released. A released version can't change: pick a higher one."
fi
[ -n "$(changelog_section "$new" <CHANGELOG.md | tr -d '[:space:]')" ] || fail "The CHANGELOG.md section for $new is empty."
major="${new%%.*}"
if [ "$major" -ge 2 ] && ! grep -q "^module .*/v$major\$" go.mod; then
	fail "Version $new needs the module path in go.mod to end in /v$major."
fi
echo "New version: $old -> $new."
