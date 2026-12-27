# Changelog

All notable changes to `cli-kit` are recorded here, newest first. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). Each section is published as
that version's GitHub Release notes.

## [0.2.1]

### Fixed

- `login --no-browser` stops waiting for the typed code after `LoginTimeout` (10
  minutes), as the browser sign-in does, and exits 3. An agent whose stdin stays
  open without sending anything used to wait forever.

## [0.2.0]

### Added

- Errors pass on the server's `code` and `hint`, in JSON, text and MCP results.

### Changed

- A 403 with code `two_factor_required` exits 3 (not signed in), as CLIs built
  from the template did, rather than 6.

### Fixed

- `/dev/null` as stdin or stdout is no longer treated as a terminal. An agent
  running `login` now waits for the browser approval instead of reading an empty
  code, a destructive command says to pass `--yes` without asking, and output
  sent there is not formatted for a person.

## [0.1.0]

The first release: the command-line plumbing of `typescript-template`, as a
module an app pins instead of copying.

### Added

- Browser and no-browser sign-in, refresh, credential storage, JSON and text
  output, configuration, `update` and MCP over stdio, from the template. The
  config file, client id and endpoints are unchanged, so people stay signed in.
- `clikittest`, to prove an app is wired correctly.
- `doctor`, `completion` (bash, zsh, fish, PowerShell) and `schema <command>`.
- `Destructive` and `DryRun` operations, with `--yes` and `--dry-run`.
- Exit codes 6 (forbidden), 7 (conflict) and 8 (rate limited).

### Changed from the template

- A 403 exits 6, not 3.
- A token refresh that fails because the server is busy or broken is no longer
  reported as a sign-out.
- `help me set-name` works without quoting the command.
