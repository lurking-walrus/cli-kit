# Changelog

All notable changes to `cli-kit` are recorded here, newest first. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). Each section is published as
that version's GitHub Release notes.

## [0.4.0]

### Added

- `Operation.Undo` says how a destructive operation can be undone, such as "It
  can be restored for 30 days." The confirmation shows that sentence instead of
  "cannot be undone". Operations without it ask as before.

## [0.3.0]

### Added

- `Config.TokenEnv` names an environment variable whose token is used instead of
  the saved sign-in while it is set, for agents and scripts. Off unless an app
  names one. The token is not saved, refreshed or printed, and goes only to the
  built-in server or the one in `<NAME>_URL`. `login` and `logout` change nothing
  while it is set. A refused token exits 3 and names the variable;
  `Config.TokenHelp` adds where to make another. `clikittest.Check` tests it.
- `whoami` says which sign-in is in use, in JSON as `signInSource`: `file` or
  `env`.

### Fixed

- Tokens are also removed from an error's `code` and `issues`, and from an answer
  that is cut short.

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
