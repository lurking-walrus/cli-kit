# Changelog

All notable changes to `cli-kit` are recorded here, newest first. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). Each section is published as
that version's GitHub Release notes.

## [0.8.0]

### Added

- `Config.Scopes` and `Config.DefaultScope` declare the permission levels an
  app's server offers. `login` asks for the default, or for another with
  `--scope`, and says which. `login` and `whoami` show the scope the server says
  it granted, and `login` says when that is less than was asked. See
  "Permission levels" in the README.
- Exit code 9: a 403 `insufficient_scope` from a server, in an app that declares
  scopes. The message gives the `login` command that gets the permission. No
  sign-in is started by itself.
- `clikittest` has `Server.HandleScoped` and `Server.GrantOnly`, and `Check`
  checks the declared scopes.

An app that declares no scopes needs no change: it sends, saves and prints what
it did before, and a 403 still exits 6.

## [0.7.0]

### Added

- On Windows the access and refresh tokens are kept in Credential Manager, and
  on Linux in the Secret Service (GNOME Keyring, KWallet), as macOS keeps them
  in the Keychain. A sign-in saved by an earlier version moves there the first
  time it is used. Without a keyring the file is used as before. See "Where the
  sign-in is kept" in the README.
- `login` says when the tokens went to the file instead of the keyring, and why.

### Changed

- An app needs no code change. `whoami` can now answer `signInSource:
  "keychain"` on Windows and Linux.
- A job that runs where the keyring can't be opened, such as a scheduled task
  with nobody signed in, can't use a sign-in that has moved there. Sign in from
  that job's own session or config folder, or give it a token.
- A still-running earlier version may report "not signed in" after the move
  until restarted, and going back to one needs one `login`.

## [0.6.0]

### Added

- A tool now keeps itself up to date. When a command runs, and at most once an
  hour, a separate process compares the binary with the server's current build
  and replaces it, checksum-verified, for the next run. The command itself does
  not wait. See "Updates" in the README for when it does not happen.
- `update --auto off` turns this off on one machine and `on` back on;
  `<NAME>_NO_AUTO_UPDATE` turns it off for one environment; and
  `Config.ManualUpdates` turns it off for an app.
- `App.AutoUpdate` for an app that can run without `Main`.
- A new build is run once (`version`) before it is installed, by `update` too.
- `doctor` says whether updates are automatic, and why the last one failed.

### Changed

- An app needs no code change. `clikittest` starts no processes and installs
  nothing.
- `update` no longer follows a redirect from https to http.

### Fixed

- On Windows, `update` works while an older build is still running, such as an
  MCP server.

## [0.5.0]

### Changed

- On macOS the access and refresh tokens are kept in the Keychain instead of the
  config file. A sign-in saved by an earlier version is moved the first time it
  is used, and nobody has to sign in again. Over SSH, in CI and on other systems
  the file is used as before. See "Where the sign-in is kept" in the README.
- `whoami` can now answer `signInSource: "keychain"`; a script that expects
  `"file"` for a saved sign-in should accept both. Its text output also says
  where the sign-in is kept.
- An app needs no code change: `Main` does it. `clikittest` still uses the file,
  so an app's tests never reach the Keychain.
- When upgrading, restart anything of the old version that is still running,
  such as an MCP server: once the tokens have moved it may report that it is not
  signed in. Going back to an earlier version needs one `login`.

### Added

- `App.Security` runs macOS `security`; nil keeps the tokens in the file.
- `doctor` says where the sign-in is kept.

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
