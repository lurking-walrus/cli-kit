package clikittest

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	clikit "github.com/lurking-walrus/cli-kit"
)

var (
	wordPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	envPattern  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	toolPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// Goes into a command people are told to run, so no spaces or shell characters.
	scopePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
)

// reserved are the global flags; a parameter with one of these names would
// never receive its value.
var reserved = map[string]bool{"h": true, "help": true, "json": true, "text": true, "v": true, "verbose": true, "url": true, "yes": true, "dry-run": true}

// Check proves an app wired the kit correctly: its identity and operations are
// well formed, every operation is a command and an MCP tool that needs a
// sign-in, and a sign-in works end to end, is refreshed, is never sent to another server and stops
// working once revoked. So does a token from Config.TokenEnv, if the app has one. An app runs it
// in its own tests:
//
//	func TestCLIWiring(t *testing.T) { clikittest.Check(t, config()) }
//
// Server-side refusal of expired, revoked and other accounts' tokens is the
// server library's to prove; this checks only the client.
func Check(t *testing.T, cfg clikit.Config) {
	t.Helper()
	if !wordPattern.MatchString(cfg.Name) {
		t.Fatalf("Name %q must be lower-case letters, digits and hyphens", cfg.Name)
	}
	if cfg.Title == "" {
		t.Error("Title is empty")
	}
	checkOperations(t, cfg)
	for _, problem := range scopeProblems(cfg) {
		t.Error(problem)
	}

	s := NewServer(t, cfg.Name)
	c := NewCLI(t, cfg, nil)
	// Signed out, no operation succeeds.
	c.requireRefused(cfg, s, "signed out")

	c.SignIn(s)
	if code := c.Run("whoami"); code != clikit.ExitOK {
		t.Fatalf("whoami exit %d: %s", code, c.Err)
	}
	saved := c.SavedConfig()
	for _, secret := range []string{saved["access_token"], saved["refresh_token"]} {
		if secret == "" {
			t.Fatal("login saved no token")
		}
		if strings.Contains(c.Out.String()+c.Err.String(), secret) {
			t.Fatal("a token was printed")
		}
	}

	// With nobody to ask, a destructive operation needs --yes.
	for _, op := range cfg.Operations {
		if !op.Destructive {
			continue
		}
		args := strings.Fields(op.Command)
		for _, p := range op.Params {
			if p.Positional {
				args = append(args, "1")
			} else {
				args = append(args, "--"+p.Name+"=1")
			}
		}
		if code := c.Run(args...); code != clikit.ExitUsage {
			t.Errorf("%s without --yes: exit %d, want %d", op.Command, code, clikit.ExitUsage)
		}
	}

	// An expired access token is refreshed without the person doing anything.
	s.ExpireAccess()
	if code := c.Run("whoami"); code != clikit.ExitOK || s.Refreshes() != 1 {
		t.Fatalf("refresh: exit %d, %d refreshes: %s", code, s.Refreshes(), c.Err)
	}

	// Saved credentials are used only with the server that issued them.
	other := NewServer(t, cfg.Name)
	if code := c.Run("--url", other.URL, "whoami"); code != clikit.ExitAuth {
		t.Errorf("whoami against another server: exit %d, want %d", code, clikit.ExitAuth)
	}

	s.RevokeAll()
	if code := c.Run("whoami"); code != clikit.ExitAuth {
		t.Errorf("whoami after revocation: exit %d, want %d", code, clikit.ExitAuth)
	}
	c.requireRefused(cfg, s, "revoked")

	if code := c.Run("logout"); code != clikit.ExitOK {
		t.Errorf("logout exit %d: %s", code, c.Err)
	}
	if c.SavedConfig()["refresh_token"] != "" {
		t.Error("logout left the sign-in on disk")
	}
	if cfg.TokenEnv != "" {
		checkTokenEnv(t, cfg)
	}
}

// checkTokenEnv proves that a token from the environment works, stays there and
// is not sent elsewhere.
func checkTokenEnv(t *testing.T, cfg clikit.Config) {
	t.Helper()
	urlEnv := clikit.EnvName(cfg.Name, "URL")
	if !envPattern.MatchString(cfg.TokenEnv) || cfg.TokenEnv == urlEnv || cfg.TokenEnv == clikit.EnvName(cfg.Name, "CONFIG_DIR") {
		t.Fatalf("TokenEnv %q must be capitals, digits and underscores, and a variable of its own", cfg.TokenEnv)
	}
	s, other := NewServer(t, cfg.Name), NewServer(t, cfg.Name)
	token, _ := s.Issue()
	c := NewCLI(t, cfg, map[string]string{urlEnv: s.URL, cfg.TokenEnv: token})
	run := func(want int, args ...string) {
		t.Helper()
		if code := c.Run(args...); code != want {
			t.Errorf("%v with %s: exit %d, want %d: %s", args, cfg.TokenEnv, code, want, c.Err)
		}
		if strings.Contains(c.Out.String()+c.Err.String(), token) {
			t.Errorf("%v printed the token", args)
		}
	}
	run(clikit.ExitOK, "--verbose", "whoami")
	run(clikit.ExitUsage, "--url", other.URL, "whoami")
	run(clikit.ExitUsage, "login")
	run(clikit.ExitUsage, "logout")
	s.RevokeAll()
	run(clikit.ExitAuth, "--verbose", "whoami")
	c.requireRefused(cfg, s, "the token is revoked")
	if len(c.SavedConfig()) != 0 {
		t.Error("a config file was written")
	}
}

// scopeProblems lists what is wrong with an app's declared permission levels.
func scopeProblems(cfg clikit.Config) []string {
	var problems []string
	seen := map[string]bool{}
	for _, s := range cfg.Scopes {
		if !scopePattern.MatchString(s.Name) || seen[s.Name] {
			problems = append(problems, fmt.Sprintf("Scopes: invalid or duplicate name %q", s.Name))
		}
		if s.Allows == "" {
			problems = append(problems, fmt.Sprintf("Scopes: %q needs Allows, to tell people what they are asked to approve", s.Name))
		}
		seen[s.Name] = true
	}
	if cfg.DefaultScope != "" && !seen[cfg.DefaultScope] {
		problems = append(problems, fmt.Sprintf("DefaultScope %q is not in Scopes", cfg.DefaultScope))
	}
	return problems
}

// requireRefused runs every operation, with a placeholder for each parameter,
// and fails if any succeeds.
func (c *CLI) requireRefused(cfg clikit.Config, s *Server, state string) {
	c.t.Helper()
	for _, op := range cfg.Operations {
		args := append([]string{"--url", s.URL}, strings.Fields(op.Command)...)
		for _, p := range op.Params {
			if p.Positional {
				args = append(args, "1")
			} else {
				args = append(args, "--"+p.Name+"=1")
			}
		}
		if op.Destructive {
			args = append(args, "--yes")
		}
		if code := c.Run(args...); code == clikit.ExitOK {
			c.t.Errorf("%s succeeded while %s", op.Command, state)
		}
	}
}

func checkOperations(t *testing.T, cfg clikit.Config) {
	t.Helper()
	tools := map[string]bool{}
	for _, op := range cfg.Operations {
		for _, w := range strings.Fields(op.Command) {
			if !wordPattern.MatchString(w) {
				t.Errorf("%q: command words must be lower-case letters, digits and hyphens", op.Command)
			}
		}
		if !toolPattern.MatchString(op.Tool) || tools[op.Tool] {
			t.Errorf("%q: missing, invalid or duplicate tool name %q", op.Command, op.Tool)
		}
		tools[op.Tool] = true
		if op.Command == "" || op.Summary == "" || op.Description == "" || op.Call == nil {
			t.Errorf("%q: Command, Summary, Description and Call are required", op.Command)
		}
		for _, p := range op.Params {
			if !wordPattern.MatchString(p.Name) || reserved[p.Name] {
				t.Errorf("%q: invalid or reserved parameter name %q", op.Command, p.Name)
			}
		}
	}

	c := NewCLI(t, cfg, nil)
	if code := c.Run("help", "--json"); code != clikit.ExitOK {
		t.Fatalf("help exit %d: %s", code, c.Err)
	}
	var help struct {
		Commands []struct{ Command string }
	}
	if err := json.Unmarshal(c.Out.Bytes(), &help); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, cmd := range help.Commands {
		if seen[cmd.Command] {
			t.Errorf("two commands are called %q", cmd.Command)
		}
		seen[cmd.Command] = true
	}
	for _, op := range cfg.Operations {
		if !seen[op.Command] {
			t.Errorf("%q is not a command", op.Command)
		}
	}

	c.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")
	if code := c.Run("mcp"); code != clikit.ExitOK {
		t.Fatalf("mcp exit %d: %s", code, c.Err)
	}
	var list struct {
		Result struct{ Tools []struct{ Name string } }
	}
	if err := json.Unmarshal(c.Out.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Result.Tools) != len(cfg.Operations) {
		t.Errorf("%d MCP tools for %d operations", len(list.Result.Tools), len(cfg.Operations))
	}
}
