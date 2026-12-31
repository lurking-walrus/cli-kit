package clikit

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Permission levels (OAuth scopes). An app that declares Config.Scopes asks
// for one at `login`, and reports the one the server says it granted. An app
// that declares none sends and saves nothing about them.

// Scope is one permission level the app's server offers.
type Scope struct {
	Name string // as the server knows it, e.g. "control"
	// Allows says what it lets the tool do, e.g. "view and change machines".
	Allows string
}

func (a *App) hasScopes() bool { return len(a.cfg.Scopes) > 0 }

// defaultScope is the one a plain `login` asks for, or "" without scopes.
func (a *App) defaultScope() string {
	if !a.hasScopes() {
		return ""
	}
	if a.cfg.DefaultScope != "" {
		return a.cfg.DefaultScope
	}
	return a.cfg.Scopes[0].Name
}

func (a *App) scopeNames() string {
	names := make([]string, len(a.cfg.Scopes))
	for i, s := range a.cfg.Scopes {
		names[i] = s.Name
	}
	return strings.Join(names, ", ")
}

func (a *App) declared(name string) (Scope, bool) {
	i := slices.IndexFunc(a.cfg.Scopes, func(s Scope) bool { return s.Name == name })
	if i < 0 {
		return Scope{}, false
	}
	return a.cfg.Scopes[i], true
}

// describe is a scope's quoted name with what it allows.
func (a *App) describe(name string) string {
	if s, ok := a.declared(name); ok && s.Allows != "" {
		return fmt.Sprintf("%q (%s)", name, s.Allows)
	}
	return fmt.Sprintf("%q", name)
}

// permissionLine says what a sign-in may do, for a person.
func (a *App) permissionLine(granted string) string {
	if granted == "" {
		return "The server hasn't said what this sign-in may do."
	}
	return "Permission: " + a.describe(granted) + "."
}

// requestedScope is what this `login` asks for.
func (a *App) requestedScope(inv *invocation) (string, error) {
	if !inv.has("scope") {
		return a.defaultScope(), nil
	}
	name := inv.flags["scope"]
	if _, ok := a.declared(name); !ok {
		return "", usageErr("unknown --scope %q. %s offers: %s", name, a.cfg.Title, a.scopeNames())
	}
	return name, nil
}

// scopeText is RFC 6749's scope: printable ASCII words separated by spaces.
var scopeText = regexp.MustCompile(`^[!#-\[\]-~]+( [!#-\[\]-~]+)*$`)

// grantedScope is the server's answer, or "" if it is nothing that can be
// shown. It is never filled in from what was asked for.
func grantedScope(s string) string {
	if len(s) > 200 || !scopeText.MatchString(s) {
		return ""
	}
	return s
}

func includesScope(granted, name string) bool {
	return slices.Contains(strings.Fields(granted), name)
}

const codeInsufficientScope = "insufficient_scope"

var challengeScope = regexp.MustCompile(`\bscope="([^"]*)"`)

// scopeRefusal turns a 403 for a missing scope (RFC 6750) into its own error.
// The person is signed in, so it neither says otherwise nor starts a sign-in.
// Other errors are returned unchanged.
func (c *Client) scopeRefusal(ce *cliError, header http.Header) *cliError {
	a := c.a
	challenge := strings.Join(header.Values("WWW-Authenticate"), ", ")
	if !a.hasScopes() || ce.Status != http.StatusForbidden ||
		(ce.APICode != codeInsufficientScope && !strings.Contains(challenge, `error="`+codeInsufficientScope+`"`)) {
		return ce
	}
	ce.code, ce.APICode, ce.Hint = ExitScope, codeInsufficientScope, ""
	// Only a scope the app declares goes into a command people are told to run.
	needs, run := "a permission this sign-in doesn't have", "<scope>"
	if m := challengeScope.FindStringSubmatch(challenge); m != nil {
		if _, ok := a.declared(m[1]); ok {
			needs, run = "the permission "+a.describe(m[1]), m[1]
		}
	}
	ce.Message = "You are signed in, but not allowed to do this: it needs " + needs + "."
	if run == "<scope>" {
		ce.Message += " The permissions are: " + a.scopeNames() + "."
	}
	if c.envToken != "" {
		ce.Message += " The token in " + a.cfg.TokenEnv + " doesn't have it: set one that does, or unset it."
		ce.Hint = a.cfg.TokenHelp
		return ce
	}
	ce.Message += " To get it, run `" + a.cfg.Name + " login --scope " + run + "` and approve it."
	return ce
}
