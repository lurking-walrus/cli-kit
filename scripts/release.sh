#!/usr/bin/env bash
# Releases the newest version in CHANGELOG.md: tags it, creates the GitHub
# Release and checks that the Go module proxy serves it. Every step is skipped
# if already done, so a failed run is safe to run again. A tag is only ever
# created, never moved: the proxy and checksum database remember the first
# content they see for a version.
#
# Needs GH_TOKEN, GITHUB_REPOSITORY and GITHUB_SHA, and a full clone.
set -euo pipefail
# shellcheck source=scripts/version.sh
source "$(dirname "${BASH_SOURCE[0]}")/version.sh"

fail() {
	echo "::error::$1" >&2
	exit 1
}

version="$(changelog_version <CHANGELOG.md)"
[ -n "$version" ] || fail "CHANGELOG.md has no '## [x.y.z]' section."
tag="v$version"
module="$(awk '$1 == "module" { print $2 }' go.mod)"

status=0
git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null || status=$?
case "$status" in
0)
	git fetch --quiet --no-tags origin "refs/tags/$tag:refs/tags/$tag"
	[ "$(git show "$tag:CHANGELOG.md" | changelog_version)" = "$version" ] ||
		fail "$tag exists on a commit whose CHANGELOG.md is not at $version. Release a higher version."
	[ -z "$(shipped_changes "$tag" "$GITHUB_SHA")" ] ||
		fail "Shipped code differs from $tag but CHANGELOG.md has no new version."
	echo "$tag is already tagged."
	;;
2)
	# Creating a ref fails if it exists, so two runs can't move it.
	gh api "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/$tag" -f "sha=$GITHUB_SHA" >/dev/null
	echo "Tagged $tag at $GITHUB_SHA."
	;;
*) fail "Could not read the tags on origin (git exit $status)." ;;
esac

if gh release view "$tag" >/dev/null 2>&1; then
	echo "The GitHub Release $tag exists."
else
	notes="$(mktemp)"
	changelog_section "$version" <CHANGELOG.md >"$notes"
	gh release create "$tag" --verify-tag --title "$tag" --notes-file "$notes"
	rm -f "$notes"
fi

# Ask the public proxy, with the checksum database on, as an app's build would.
work="$(mktemp -d)"
cd "$work"
printf 'module release-check\n\ngo 1.23\n' >go.mod
for attempt in 1 2 3 4 5 6 7 8; do
	if GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOPRIVATE='' GONOPROXY='' GONOSUMDB='' GOFLAGS='' \
		go mod download "$module@$tag"; then
		echo "$module@$tag resolves through the Go module proxy."
		exit 0
	fi
	echo "Not on the proxy yet (attempt $attempt)."
	sleep "$((attempt * ${PROXY_WAIT_SECONDS:-15}))"
done
fail "$module@$tag does not resolve through proxy.golang.org. The tag and Release exist; re-run this job."
