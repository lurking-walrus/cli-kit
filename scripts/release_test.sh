#!/usr/bin/env bash
# Tests check-version.sh and release.sh in a throwaway repository, with stand-ins
# for `gh` and `go`. No network.
set -euo pipefail
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export ORIGIN="$tmp/origin.git" STATE="$tmp/state"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GITHUB_REPOSITORY=o/r GH_TOKEN=unused PROXY_WAIT_SECONDS=0
mkdir -p "$tmp/bin" "$STATE"

cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
"api "*) # create a ref; fails if it exists
	ref="${4#ref=}" sha="${6#sha=}"
	git -C "$ORIGIN" update-ref "$ref" "$sha" 0000000000000000000000000000000000000000 ;;
"release view") test -f "$STATE/release-$3" ;;
"release create")
	test ! -f "$STATE/fail-release"
	while [ "$1" != --notes-file ]; do shift; done
	cp "$2" "$STATE/notes"
	touch "$STATE/release-v$(cat "$STATE/version")" ;;
*) echo "unexpected gh $*" >&2; exit 1 ;;
esac
GH
cat >"$tmp/bin/go" <<'GO'
#!/usr/bin/env bash
test ! -f "$STATE/fail-proxy"
GO
chmod +x "$tmp/bin/gh" "$tmp/bin/go"
export PATH="$tmp/bin:$PATH"

git init -q --bare "$ORIGIN"
git init -q -b main "$tmp/repo"
cd "$tmp/repo"
git remote add origin "$ORIGIN"
printf 'module example.com/kit\n\ngo 1.23\n' >go.mod

changelog() { # versions, newest first
	{
		echo "# Changelog"
		for v in "$@"; do printf '\n## [%s]\n\n- notes for %s\n' "$v" "$v"; done
	} >CHANGELOG.md
	echo "$1" >"$STATE/version"
}
commit() {
	git add -A
	git commit -qm "$1"
	git push -q origin HEAD:main
}
release() { GITHUB_SHA="$(git rev-parse HEAD)" bash "$scripts/release.sh" >"$STATE/log" 2>&1; }
guard() { bash "$scripts/check-version.sh" "$1" >"$STATE/log" 2>&1; }
tagged() { git -C "$ORIGIN" rev-parse "refs/tags/$1"; }
die() {
	echo "FAIL: $1" >&2
	cat "$STATE/log" >&2
	exit 1
}

changelog 0.1.0
echo "package kit" >kit.go
commit first
first="$(git rev-parse HEAD)"

touch "$STATE/fail-release"
if release; then die "a failed Release must fail the run"; fi
rm "$STATE/fail-release"
release || die "re-run after a failed Release"
[ "$(tagged v0.1.0)" = "$first" ] || die "v0.1.0 is not on the first commit"
grep -q "notes for 0.1.0" "$STATE/notes" || die "release notes"

echo docs >README.md
commit docs
release || die "a docs-only merge"
[ "$(tagged v0.1.0)" = "$first" ] || die "the tag moved"

touch "$STATE/fail-proxy"
if release; then die "an unresolvable module must fail the run"; fi
rm "$STATE/fail-proxy"

echo "// changed" >>kit.go
git add -A && git commit -qm "code without a version"
if guard HEAD~1; then die "guard let shipped code through without a version"; fi
if release; then die "release ignored unreleased code"; fi
[ "$(tagged v0.1.0)" = "$first" ] || die "the tag moved"

changelog 0.1.1 0.1.0
git add -A && git commit -qm "with a version"
guard HEAD~2 || die "guard refused a new version"
git push -q origin HEAD:main
release || die "release 0.1.1"
[ "$(tagged v0.1.1)" = "$(git rev-parse HEAD)" ] || die "v0.1.1"

git fetch -q origin --tags
echo "package kit" >kit_test.go
git add -A && git commit -qm "tests only"
guard HEAD~1 || die "guard asked for a version for a test-only change"

changelog 0.0.9 0.1.1
git add -A && git commit -qm lower
if guard HEAD~1; then die "guard allowed a lower version"; fi
printf '# Changelog\n\n## [0.2.0]\n\n## [0.1.1]\n\n- x\n' >CHANGELOG.md
git add -A && git commit -qm empty
if guard HEAD~2; then die "guard allowed an empty section"; fi
changelog 2.0.0 0.1.1
git add -A && git commit -qm major
if guard HEAD~3; then die "guard allowed v2 without a /v2 module path"; fi

echo "ok: release scripts"
