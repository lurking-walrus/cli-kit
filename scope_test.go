package clikit_test

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	clikit "github.com/lurking-walrus/cli-kit"
	"github.com/lurking-walrus/cli-kit/clikittest"
)

// scopedConfig is testConfig with two permission levels and a change that
// needs the higher one.
func scopedConfig() clikit.Config {
	cfg := testConfig()
	cfg.Scopes = []clikit.Scope{{Name: "view", Allows: "look, but change nothing"}, {Name: "control", Allows: "look and change things"}}
	cfg.DefaultScope = "view"
	cfg.Operations = append(cfg.Operations, clikit.Operation{
		Command: "thing pause", Tool: "thing_pause", Summary: "Pause the thing", Description: "Pause it.",
		Call: func(c *clikit.Client, _ map[string]any) ([]byte, error) { return c.Do("POST", "/thing/pause", nil) },
	})
	return cfg
}

func scopedSetup(t *testing.T) (*clikittest.Server, *clikittest.CLI) {
	t.Helper()
	s := clikittest.NewServer(t, cliName)
	s.HandleScoped("POST /api/v1/thing/pause", "control", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"paused":true}`)
	})
	return s, clikittest.NewCLI(t, scopedConfig(), nil)
}

// askedScope records the scope of each approval URL, keeping any earlier hook.
func askedScope(c *clikittest.CLI) *string {
	var asked string
	next := c.OnAuthorizeURL
	c.OnAuthorizeURL = func(u string) {
		p, _ := url.Parse(u)
		asked = p.Query().Get("scope")
		if next != nil {
			next(u)
		}
	}
	return &asked
}

// tokenBodies records what is sent to the token endpoint.
func tokenBodies(c *clikittest.CLI) *[]string {
	var bodies []string
	c.HTTP = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/oauth/token") {
			b, _ := io.ReadAll(req.Body)
			bodies = append(bodies, string(b))
			req.Body = io.NopCloser(bytes.NewReader(b))
		}
		return http.DefaultTransport.RoundTrip(req)
	})}
	return &bodies
}

func twoHoursOn() time.Time { return time.Now().Add(2 * time.Hour) }

// An app that declares no scopes sends and saves exactly what it did before.
func TestWithoutScopesTheRequestsAreUnchanged(t *testing.T) {
	s, c := setup(t)
	s.GrantOnly("surprise") // a server that reports a scope anyway
	var raw string
	c.BrowserApproves(s, false)
	c.OnAuthorizeURL = func(u string) { raw = u }
	bodies := tokenBodies(c)
	if code := c.Run("--url", s.URL, "login", "--device", "Box"); code != clikit.ExitOK {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := s.URL + "/cli-auth?client_id=example-app-cli&code_challenge=" + q.Get("code_challenge") +
		"&code_challenge_method=S256&device=Box&redirect_uri=" + url.QueryEscape(q.Get("redirect_uri")) +
		"&response_type=code&state=" + q.Get("state")
	if raw != want {
		t.Fatalf("authorize URL\n got %s\nwant %s", raw, want)
	}
	if strings.Contains(c.Out.String(), "scope") || strings.Contains(c.Err.String(), "permission") {
		t.Fatalf("output mentions a scope: %s %s", c.Out, c.Err)
	}
	c.Now = twoHoursOn
	if code := c.Run("whoami"); code != clikit.ExitOK || strings.Contains(c.Out.String(), "scope") {
		t.Fatalf("whoami %d: %s %s", code, c.Out, c.Err)
	}
	if len(*bodies) != 2 || strings.Contains(strings.Join(*bodies, ""), "scope") {
		t.Fatalf("token requests %q", *bodies)
	}
	if _, ok := c.SavedConfig()["scope"]; ok {
		t.Fatal("a scope was saved")
	}
	if code := c.Run("login", "--scope", "control"); code != clikit.ExitUsage {
		t.Fatalf("--scope without scopes: exit %d", code)
	}
	c.Run("help")
	if _, ok := clikittest.Decode(t, c.Out)["exitCodes"].(map[string]any)["9"]; ok {
		t.Fatal("exit code 9 listed")
	}
}

func TestWithoutScopesAScopeRefusalIsAPlain403(t *testing.T) {
	cfg := scopedConfig()
	cfg.Scopes, cfg.DefaultScope = nil, ""
	s, _ := scopedSetup(t)
	c := clikittest.NewCLI(t, cfg, nil)
	c.SignIn(s)
	if code := c.Run("thing", "pause"); code != clikit.ExitForbidden {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
}

func TestLoginAsksForTheDefaultScopeAndSaysSo(t *testing.T) {
	s, c := scopedSetup(t)
	asked := askedScope(c)
	c.SignIn(s)
	if *asked != "view" {
		t.Fatalf("asked for %q", *asked)
	}
	if !strings.Contains(c.Err.String(), `Asking for the "view" (look, but change nothing) permission`) {
		t.Fatalf("stderr %q", c.Err)
	}
	if got := clikittest.Decode(t, c.Out); got["scope"] != "view" || got["requestedScope"] != nil {
		t.Fatalf("login %v", got)
	}
}

func TestLoginCanAskForMoreThroughTheBrowserAndByTypedCode(t *testing.T) {
	for _, typed := range []bool{false, true} {
		s, c := scopedSetup(t)
		c.CanOpen = func() bool { return !typed }
		if typed {
			typedCode(t, s, c)
		} else {
			c.BrowserApproves(s, false)
		}
		asked := askedScope(c)
		if code := c.Run("--url", s.URL, "login", "--scope", "control"); code != clikit.ExitOK {
			t.Fatalf("typed=%v exit %d: %s", typed, code, c.Err)
		}
		if *asked != "control" || !strings.Contains(c.Err.String(), `Asking for the "control" (look and change things) permission`) {
			t.Fatalf("typed=%v asked %q, stderr %q", typed, *asked, c.Err)
		}
		if code := c.Run("thing", "pause"); code != clikit.ExitOK {
			t.Fatalf("typed=%v pause exit %d: %s", typed, code, c.Err)
		}
		if code := c.Run("whoami"); code != clikit.ExitOK || clikittest.Decode(t, c.Out)["scope"] != "control" {
			t.Fatalf("typed=%v whoami %d: %s", typed, code, c.Out)
		}
	}
}

func TestLoginRefusesAScopeTheAppDoesNotOffer(t *testing.T) {
	for _, bad := range []string{"admin", "", "view control"} {
		s, c := scopedSetup(t)
		c.OpenBrowser = func(string) error { t.Fatal("the browser was opened"); return nil }
		if code := c.Run("--url", s.URL, "login", "--scope="+bad); code != clikit.ExitUsage {
			t.Fatalf("%q: exit %d: %s", bad, code, c.Err)
		}
		if !strings.Contains(c.Err.String(), "view, control") {
			t.Fatalf("%q: stderr %q", bad, c.Err)
		}
	}
}

func TestTheGrantedScopeIsShownNotTheRequestedOne(t *testing.T) {
	s, c := scopedSetup(t)
	s.GrantOnly("view")
	c.BrowserApproves(s, false)
	if code := c.Run("--url", s.URL, "login", "--scope", "control"); code != clikit.ExitOK {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	if got := clikittest.Decode(t, c.Out); got["scope"] != "view" || got["requestedScope"] != "control" {
		t.Fatalf("login %v", got)
	}
	if !strings.Contains(c.Err.String(), `You asked for "control", but the server granted "view"`) {
		t.Fatalf("stderr %q", c.Err)
	}
	c.StdoutTTY = true
	if code := c.Run("whoami"); code != clikit.ExitOK || !strings.Contains(c.Out.String(), `Permission: "view"`) || strings.Contains(c.Out.String(), "control") {
		t.Fatalf("whoami %d: %s", code, c.Out)
	}
}

// A server that doesn't say what it granted is not assumed to have agreed.
func TestASilentServerIsNotReportedAsGrantingTheRequest(t *testing.T) {
	s, c := scopedSetup(t)
	c.BrowserApproves(s, false)
	c.HTTP = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err == nil && strings.HasSuffix(req.URL.Path, "/oauth/token") {
			b, _ := io.ReadAll(resp.Body)
			resp.Body = body(strings.Replace(string(b), `"scope"`, `"ignored"`, 1))
		}
		return resp, err
	})}
	if code := c.Run("--url", s.URL, "login", "--scope", "control"); code != clikit.ExitOK {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	if got := clikittest.Decode(t, c.Out); got["scope"] != nil || got["requestedScope"] != "control" {
		t.Fatalf("login %v", got)
	}
	if !strings.Contains(c.Err.String(), "didn't say what it granted") {
		t.Fatalf("stderr %q", c.Err)
	}
	if code := c.Run("whoami"); code != clikit.ExitOK || clikittest.Decode(t, c.Out)["scope"] != nil {
		t.Fatalf("whoami %d: %s", code, c.Out)
	}
}

// A granted scope is printed to a terminal, so it must look like one.
func TestAMalformedGrantedScopeIsNotPrinted(t *testing.T) {
	s, c := scopedSetup(t)
	s.GrantOnly("view\x1b[2J")
	c.BrowserApproves(s, false)
	if code := c.Run("--url", s.URL, "login"); code != clikit.ExitOK {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	if strings.Contains(c.Out.String()+c.Err.String(), "[2J") || c.SavedConfig()["scope"] != "" {
		t.Fatalf("shown or saved: %s %s", c.Out, c.Err)
	}
}

func TestADeclinedOrFailedUpgradeKeepsTheSignIn(t *testing.T) {
	cases := map[string]func(s *clikittest.Server, c *clikittest.CLI) []string{
		"declined in the browser": func(s *clikittest.Server, c *clikittest.CLI) []string {
			c.BrowserApproves(s, true)
			return nil
		},
		"no code typed": func(_ *clikittest.Server, c *clikittest.CLI) []string {
			c.Stdin = strings.NewReader("")
			return []string{"--no-browser"}
		},
		"wrong code typed": func(_ *clikittest.Server, c *clikittest.CLI) []string {
			c.Stdin = strings.NewReader("WRONG-CODE\n")
			return []string{"--no-browser"}
		},
		"nobody answers": func(_ *clikittest.Server, c *clikittest.CLI) []string {
			c.OpenBrowser = func(string) error { return nil }
			c.LoginTimeout = 50 * time.Millisecond
			return nil
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			s, c := scopedSetup(t)
			c.SignIn(s)
			before, err := os.ReadFile(c.ConfigPath())
			if err != nil {
				t.Fatal(err)
			}
			args := append([]string{"login", "--scope", "control"}, prepare(s, c)...)
			if code := c.Run(args...); code != clikit.ExitAuth {
				t.Fatalf("exit %d: %s", code, c.Err)
			}
			if !strings.Contains(c.Err.String(), "earlier sign-in is unchanged") {
				t.Fatalf("stderr %q", c.Err)
			}
			after, _ := os.ReadFile(c.ConfigPath())
			if !bytes.Equal(before, after) {
				t.Fatal("the saved sign-in changed")
			}
			if code := c.Run("me"); code != clikit.ExitOK {
				t.Fatalf("me exit %d: %s", code, c.Err)
			}
		})
	}
}

func TestMissingScopeHasItsOwnErrorAndNeverSignsIn(t *testing.T) {
	s, c := scopedSetup(t)
	c.SignIn(s)
	before := c.SavedConfig()
	c.OpenBrowser = func(string) error { t.Error("a sign-in was started"); return nil }
	c.StdinTTY = true

	if code := c.Run("thing", "pause"); code != clikit.ExitScope || code == clikit.ExitAuth || code == clikit.ExitForbidden {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	got := clikittest.Decode(t, c.Err)
	msg := got["error"].(string)
	for _, want := range []string{"You are signed in", `"control"`, "look and change things", cliName + " login --scope control"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q lacks %q", msg, want)
		}
	}
	if got["code"] != "insufficient_scope" || got["status"].(float64) != 403 {
		t.Fatalf("error %v", got)
	}
	if after := c.SavedConfig(); after["refresh_token"] != before["refresh_token"] || s.Refreshes() != 0 {
		t.Fatal("the sign-in was touched")
	}

	res := mcpExchange(t, c, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"thing_pause","arguments":{}}}`)
	text := res[0]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "login --scope control") {
		t.Fatalf("mcp %q", text)
	}
}

// Only a scope the app declares is put in the command people are told to run.
func TestAServersUnknownScopeIsNotPutInACommand(t *testing.T) {
	s, _ := scopedSetup(t)
	s.HandleScoped("GET /api/v1/other", "x;rm", func(http.ResponseWriter, *http.Request) {})
	cfg := scopedConfig()
	cfg.Operations = append(cfg.Operations, clikit.Operation{Command: "other", Tool: "other", Summary: "Other", Description: "Other.",
		Call: func(c *clikit.Client, _ map[string]any) ([]byte, error) { return c.Do("GET", "/other", nil) }})
	c := clikittest.NewCLI(t, cfg, nil)
	c.SignIn(s)
	if code := c.Run("other"); code != clikit.ExitScope || strings.Contains(c.Err.String(), "x;rm") {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	if !strings.Contains(c.Err.String(), "login --scope") {
		t.Fatalf("stderr %q", c.Err)
	}
}

func TestARefreshNeverAsksForAScope(t *testing.T) {
	s, c := scopedSetup(t)
	c.SignIn(s)
	bodies := tokenBodies(c)
	c.Now = twoHoursOn
	if code := c.Run("thing", "pause"); code != clikit.ExitScope {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	if len(*bodies) != 1 || strings.Contains((*bodies)[0], "scope") || c.SavedConfig()["scope"] != "view" {
		t.Fatalf("refresh %q, saved %v", *bodies, c.SavedConfig())
	}
}

// A sign-in saved before the app declared scopes keeps working.
func TestASignInSavedWithoutAScopeKeepsWorking(t *testing.T) {
	s, c := setup(t)
	c.SignIn(s)
	saved, err := os.ReadFile(c.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	up := clikittest.NewCLI(t, scopedConfig(), nil)
	if err := os.WriteFile(up.ConfigPath(), saved, 0o600); err != nil {
		t.Fatal(err)
	}
	up.StdoutTTY = true
	if code := up.Run("whoami"); code != clikit.ExitOK || !strings.Contains(up.Out.String(), "hasn't said what this sign-in may do") {
		t.Fatalf("whoami %d: %s %s", code, up.Out, up.Err)
	}
}

func TestCheckPassesForAnAppWithScopes(t *testing.T) { clikittest.Check(t, scopedConfig()) }

func TestScopesAreListedInHelp(t *testing.T) {
	_, c := scopedSetup(t)
	c.Run("help")
	if _, ok := clikittest.Decode(t, c.Out)["exitCodes"].(map[string]any)["9"]; !ok {
		t.Fatal("exit code 9 not listed")
	}
	c.StdoutTTY = true
	c.Run("help", "login")
	if !strings.Contains(c.Out.String(), "view, control") || !slices.Contains(strings.Fields(c.Out.String()), "[--scope") {
		t.Fatalf("help %q", c.Out)
	}
}
