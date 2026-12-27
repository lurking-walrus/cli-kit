#!/usr/bin/env bash
# Shared by check-version.sh and release.sh. CHANGELOG.md is the one place the
# version is written: the newest "## [x.y.z]" section.

# changelog_version: the newest released version on stdin, or nothing.
changelog_version() {
	sed -n 's/^## \[\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)\].*/\1/p' | sed -n 1p
}

# changelog_section <version>: that version's notes from stdin.
changelog_section() {
	awk -v head="## [$1]" '
		/^## \[/ { if (found) exit; if (index($0, head) == 1) { found = 1; next } }
		found { print }
	'
}

# shipped_changes <from> <to>: changed files that an app's build compiles.
shipped_changes() {
	git diff --name-only "$1" "$2" -- '*.go' go.mod ':(exclude)*_test.go'
}
