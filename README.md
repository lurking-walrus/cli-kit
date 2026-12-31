# cli-kit

The part of an app's command-line tool that is the same in every app. Go,
standard library only, so it builds into one static binary.

- Sign in through the browser (OAuth 2.0 with PKCE and a loopback redirect), or
  with a typed code when there is no browser; rotating refresh tokens.
- Tokens in the macOS Keychain, Windows Credential Manager or the Linux Secret
  Service, and otherwise in a file only the user can read,
  and never sent to another server.
- Optionally a token from an environment variable, for agents and scripts.
- Optionally, permission levels (OAuth scopes): `login` can ask for more.
- JSON for scripts and agents, text for people; stable exit codes.
- `login`, `logout`, `whoami`, `update`, `doctor`, `completion`, `schema`,
  `mcp`, `version`, `help`.
- Each operation you declare is both a command and an MCP tool.

It is a library. Each app keeps its own server, users and tokens.

## Install

```bash
go get github.com/lurking-walrus/cli-kit@v0.8.0
```

Go 1.23 or later.

## Wire it up

```go
package main

import (
	"os"

	clikit "github.com/lurking-walrus/cli-kit"
)

// Set at build time: -ldflags "-X main.version=... -X main.defaultURL=https://..."
var version, defaultURL = "dev", ""

func config() clikit.Config {
	return clikit.Config{
		Name:       "my-app", // binary, config folder, env prefix, client id
		Title:      "My App",
		Version:    version,
		DefaultURL: defaultURL,
		Operations: []clikit.Operation{{
			Command:     "me",
			Tool:        "me_get",
			Summary:     "Show your profile",
			Description: "Get the signed-in user's profile.",
			ReadOnly:    true,
			Call: func(c *clikit.Client, _ map[string]any) ([]byte, error) {
				return c.Do("GET", "/me", nil) // /api/v1/me
			},
		}},
	}
}

func main() { os.Exit(clikit.New(config()).Main()) }
```

Then prove it is wired correctly, in the app's own CI:

```go
package main

import (
	"testing"

	"github.com/lurking-walrus/cli-kit/clikittest"
)

func TestCLIWiring(t *testing.T) { clikittest.Check(t, config()) }
```

`Check` signs in against a fake server and fails if an operation works while
signed out or revoked, a token is printed or sent to another server, a refresh
does not happen, or a destructive operation runs without `--yes`. It does not
test your server: prove there that expired, revoked and other accounts' tokens
are refused. To test your own operations, use `clikittest.NewServer`,
`Server.Handle` and `clikittest.NewCLI`.

Do not change `Name` once people have signed in: it names the config folder and
the OAuth client id.

## Permission levels

If your server gives a sign-in one of several levels, declare them:

```go
Scopes: []clikit.Scope{
	{Name: "view", Allows: "view, but change nothing"},
	{Name: "control", Allows: "view and change"},
},
DefaultScope: "view", // empty: the first
```

- `login` asks for the default and `login --scope control` for more, in the
  browser or with a typed code. It says what it is asking for. The person
  approves it, or not, on your server's page.
- `login` and `whoami` show what the server said it granted (`scope` in JSON),
  never what was asked for. `login` says when it got less, and then also gives
  `requestedScope`. If the server says nothing, neither claims anything.
- More permission is always a new approval: a refresh never asks for a scope.
  A `login` that is declined or fails leaves the earlier sign-in as it was. One
  that succeeds replaces it on this machine; the server still lists the earlier
  one until it is signed out or expires.
- A 403 `insufficient_scope` exits 9, says that you are signed in and gives the
  `login --scope` command. It never starts a sign-in itself.
- A sign-in saved before shows no scope until the server next names one, at the
  latest when the access token is refreshed. A token from the environment
  shows none.

Without `Scopes`, nothing about them is sent, saved or printed, there is no
`--scope` flag and a 403 exits 6.

In your tests, `Server.HandleScoped` adds a route that needs a level and
`Server.GrantOnly` makes the fake server grant less than it is asked for.

## Where the sign-in is kept

The server's address and the device name are in
`<user config dir>/<Name>/config.json`. The access and refresh tokens are kept
in the system's keyring. Where there is none to use, they are in that file,
which only you can read.

| System | Keyring | Entry |
| --- | --- | --- |
| macOS | login Keychain | generic password, service `<Name>-cli`, account the config file's path |
| Windows | Credential Manager | generic credential `<Name>-cli:<config file's path>` |
| Linux | Secret Service (GNOME Keyring, KWallet) | default collection, attributes `service` and `account` as on macOS |

- The file is used over SSH, in CI (`CI` is set), and when the keyring can't be
  written: a server or container with no D-Bus session, a locked or missing
  collection, a Windows session without Credential Manager. `login` then says
  once where the tokens went and why.
- Windows Credential Manager holds 2560 bytes in an entry. A longer sign-in
  (both tokens and the address) is not split: it stays in the file.
- A sign-in already in the keyring is still read from there over SSH or in CI
  if it can be. If it can't, the command says so and exits 3. So a job that runs
  where the keyring is closed, such as a scheduled task that runs while nobody
  is signed in, needs its own `login` there, a different `<NAME>_CONFIG_DIR`, or
  a token from the environment.
- On Windows and Linux nothing ever asks you to unlock or create a keyring, so a
  command nobody is watching does not wait for a prompt. One call to the Secret
  Service is given 10 seconds.
- `doctor` says where the tokens are and why; `whoami` does too, in JSON as
  `signInSource`: `keychain` (any of the three), `file` or `env`.
- A sign-in saved by an earlier version is moved the first time it is used, and
  leaves the file only after the keyring has given it back.
- No token is put in a process's arguments. On macOS `/usr/bin/security` takes
  it on standard input; Windows is called directly, and the Secret Service over
  the session bus's local socket.
- The keyring encrypts the tokens and keeps them out of the config folder, but
  does not ask before another program run by the same user reads them.
- `Main` sets this up. `New` does not, so a test, or a program that only calls
  `Run`, uses the file.

`go test` never touches a keyring. To try the one on a Windows or Linux machine,
which writes and removes one entry named `cli-kit-keyring-test-cli`:

```
CLI_KIT_TEST_KEYRING=1 go test -run TestRealKeyring -v .
```

## A token from the environment

If your server gives people tokens for agents and scripts, name a variable:

```go
TokenEnv:  "MY_APP_TOKEN",
TokenHelp: "Make another at https://app.example.com/tokens.",
```

While it is set, its token is used instead of the saved sign-in, for commands
and for `mcp`:

- It is sent as `Authorization: Bearer`, like an access token. It is never saved,
  refreshed or printed.
- It goes only to the built-in server, or to the one in `<NAME>_URL`. With `--url`
  or a saved address that is neither, the command exits 2 and sends nothing. It
  doesn't follow a redirect to another address.
- If the server refuses it (401), the command exits 3, names the variable and adds
  `TokenHelp`. It never falls back to the saved sign-in.
- `login` and `logout` say that it is set, change nothing and exit 2.
- `whoami` and `doctor` say which of the two is in use. `GET /me` must answer to
  such a token.

What the token may do is the server's to decide.

## Updates

A released tool keeps itself current while it is used. When a command runs, and
at most once an hour, `Main` starts a separate process that reads
`SHA256SUMS.txt` from the server, and if this binary is not the server's build,
downloads that build, checks its checksum, runs it once and puts it in place.
The command does not wait for it; the next one runs the new build, and says so
once in a terminal.

It follows the server's current build even when that is an older one, so taking
a bad build back is a deploy.

It does not happen:

- for a development build (`Version` is `dev`, or `DefaultURL` is not https);
- after `<name> update --auto off`, until `--auto on`;
- while `<NAME>_NO_AUTO_UPDATE` or `CI` is set;
- for a copy that Homebrew or Scoop installed, which they update;
- in an app that sets `ManualUpdates`.

`<name> update` still updates at once. `<name> doctor` says which applies, and why
the last automatic update failed if it did.

- It uses only the built-in `DefaultURL`: never `--url`, `<NAME>_URL` or a saved
  server. `update` typed by a person uses the server they chose.
- The checksum comes from the same server as the build. It catches a damaged
  download, not a server someone has taken over: whoever can deploy the app can
  run code on its users' machines.
- An app that can start without `Main`, such as one with a screen of its own,
  or its own commands, calls `App.AutoUpdate()` first in its `main` function.

## Server contract

| Route | Purpose |
| --- | --- |
| `GET /cli-auth` | approval page: `response_type=code`, `client_id=<Name>-cli`, `redirect_uri` (loopback or `urn:ietf:wg:oauth:2.0:oob`), `code_challenge` (S256), `state`, `device`, and `scope` if the app declares any |
| `POST /api/v1/oauth/token` | `authorization_code` and `refresh_token` grants, JSON; refresh tokens rotate |
| `POST /api/v1/oauth/revoke` | revoke a refresh token |
| `GET /api/v1/me` | `{"user": {"name", "email", ...}}`, used by `login`, `whoami`, `doctor` |
| `GET /downloads/SHA256SUMS.txt` | checksums of `<Name>-<os>-<arch>.bin` (`.exe` on Windows), used by `update` and `doctor` |

`/api/v1` takes `Authorization: Bearer <access token>` and answers errors as
`{"error": "...", "code": "...", "hint": "...", "issues": [...]}`, all but
`error` optional. `code` and `hint` are passed on; the exit code follows the
status, except `two_factor_required` and, with scopes, `insufficient_scope`.

With scopes, the token endpoint answers with `scope`, the level granted
(RFC 6749), and a route that needs a higher one answers 403 with `code`
`insufficient_scope` or `WWW-Authenticate: Bearer error="insufficient_scope",
scope="control"` (RFC 6750). Name the scope in that header, so the person is
told which one to ask for. A server that predates scopes must accept the
`scope` parameter or ignore it.

## Writes that need care

Set `Destructive` on an operation that deletes or overwrites. The command asks
first, and without a terminal requires `--yes`. The MCP tool is marked
destructive, and the agent's host decides whether to ask.

The question says the command cannot be undone. If it can, set `Undo` to a
sentence saying how (`"It can be restored for 30 days."`), shown in its place.
`--yes` is still needed without a terminal.

Set `DryRun` **only after** the server route honours it. With `--dry-run` (or
the MCP argument `dry_run`) every non-GET request carries `Dry-Run: true`; the
server must change nothing and answer with the header `Dry-Run: true`. A
missing answer header is reported as an error, but the change has by then
already been made. Commands without `DryRun` refuse `--dry-run`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | other error, or a failed `doctor` check |
| 2 | usage, or a destructive command not confirmed |
| 3 | not signed in, expired, revoked or not approved (401); two-factor still to set up |
| 4 | not found (404) |
| 5 | input rejected (400, 422) |
| 6 | signed in but not allowed (403) |
| 7 | conflict (409, 412) |
| 8 | rate limited (429); `retryAfter` gives the seconds |
| 9 | signed in without the permission level (403 `insufficient_scope`), in apps with scopes |

## Upgrade

Add [docs/consumer-dependabot.yml](docs/consumer-dependabot.yml) to the app.
Each release then arrives as a pull request that the app's tests gate. Read the
release notes, then merge.

Coming from `cli/` in `typescript-template`: replace its plumbing with the code
above and move your operations into `Config.Operations`. People stay signed in
while `Name` is unchanged. One change to scripts: a 403 now exits 6, not 3, and
409 and 429 have their own codes.

## Stop using it

Copy this module's Go files (and `clikittest/` if you use `Check`) into the
app, change the import path, and remove the `require` line. It has no other
dependencies.

## Releasing

Add a `## [x.y.z]` section to [CHANGELOG.md](CHANGELOG.md) in the pull request
that changes shipped code; `Version guard` fails without one. Merging it runs
the tests, creates the tag and GitHub Release, and checks that
`proxy.golang.org` serves the version. Nothing else is needed, and no secret is
stored.

- A failed run is safe to re-run. It also retries daily.
- A tag is never moved. To fix a bad release, release a higher version.
- Merge with your own account or a GitHub App: GitHub starts no workflow for a
  merge made with another workflow's `GITHUB_TOKEN` (the daily run would still
  release it).
- The repository must be public, or the module proxy cannot read it.

## Develop

```bash
gofmt -l . && go vet ./... && go test -race ./...
bash scripts/release_test.sh
```

## License

Apache-2.0
