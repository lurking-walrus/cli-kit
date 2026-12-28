package clikit_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	clikit "github.com/lurking-walrus/cli-kit"
	"github.com/lurking-walrus/cli-kit/clikittest"
)

const tokenEnv = "EXAMPLE_APP_TOKEN"

func tokenConfig() clikit.Config {
	cfg := itemsConfig()
	cfg.TokenEnv, cfg.TokenHelp = tokenEnv, "Make another at https://app.example.com/tokens."
	return cfg
}

// withToken is signed in as one session, with another session's token in the
// environment. Change env to change what the next command sees.
func withToken(t *testing.T) (s *clikittest.Server, c *clikittest.CLI, env map[string]string, token string) {
	t.Helper()
	s = clikittest.NewServer(t, cliName)
	env = map[string]string{"EXAMPLE_APP_URL": s.URL}
	c = clikittest.NewCLI(t, tokenConfig(), env)
	c.SignIn(s)
	token, _ = s.Issue()
	env[tokenEnv] = token
	return s, c, env, token
}

func TestCheckPassesWithATokenVariable(t *testing.T) { clikittest.Check(t, tokenConfig()) }

func TestATokenVariableIsUsedInsteadOfTheSavedSignIn(t *testing.T) {
	s, c, env, token := withToken(t)
	var sent string
	s.Handle("GET /api/v1/status/200", func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get("Authorization")
		w.Write([]byte(`{}`))
	})
	before, err := os.ReadFile(c.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if code := c.Run("items", "status", "200"); code != clikit.ExitOK || sent != "Bearer "+token {
		t.Fatalf("exit %d, the token was not sent: %s", code, c.Err)
	}
	c.Run("whoami")
	if got := clikittest.Decode(t, c.Out); got["signInSource"] != "env" || got["tokenEnv"] != tokenEnv || got["device"] != nil {
		t.Errorf("whoami %v", got)
	}
	if c.Run("whoami", "--text"); !strings.Contains(c.Out.String(), "Using the token in "+tokenEnv) {
		t.Errorf("whoami --text: %s", c.Out)
	}
	// Signing in and out change nothing, here or on the server.
	for _, command := range []string{"login", "logout"} {
		if code := c.Run(command); code != clikit.ExitUsage || !strings.Contains(c.Err.String(), tokenEnv+" is set") {
			t.Errorf("%s: exit %d: %s", command, code, c.Err)
		}
	}
	if after, _ := os.ReadFile(c.ConfigPath()); string(after) != string(before) || len(s.Revoked()) != 0 {
		t.Error("the saved sign-in was changed")
	}
	// Unset, or empty, the saved sign-in is back.
	env[tokenEnv] = " "
	c.Run("whoami")
	if got := clikittest.Decode(t, c.Out); got["signInSource"] != "file" {
		t.Errorf("whoami without it %v", got)
	}
}

func TestATokenVariableNeedsNoReadableConfig(t *testing.T) {
	_, c, _, _ := withToken(t)
	if err := os.WriteFile(c.ConfigPath(), []byte("not JSON"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := c.Run("whoami"); code != clikit.ExitOK {
		t.Errorf("exit %d: %s", code, c.Err)
	}
}

func TestARefusedTokenNamesItsVariable(t *testing.T) {
	s, c, env, _ := withToken(t)
	env[tokenEnv] = "wrong-token-0123456789"
	for _, args := range [][]string{{"whoami"}, {"me"}, {"me", "--verbose", "--text"}} {
		code := c.Run(args...)
		if said := c.Err.String(); code != clikit.ExitAuth || !strings.Contains(said, "The token in "+tokenEnv+" was refused") ||
			!strings.Contains(said, "app.example.com/tokens") || strings.Contains(said, "wrong-token") {
			t.Errorf("%v: exit %d: %s", args, code, said)
		}
	}
	if s.Refreshes() != 0 {
		t.Error("the saved sign-in was refreshed")
	}
	if code := c.Run("doctor"); code != clikit.ExitError || !strings.Contains(c.Out.String(), "set another token in "+tokenEnv) {
		t.Errorf("doctor: exit %d: %s", code, c.Out)
	}
	c.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"me_get"}}` + "\n")
	c.Run("mcp")
	if out := c.Out.String(); !strings.Contains(out, "The token in "+tokenEnv) || strings.Contains(out, "wrong-token") {
		t.Errorf("mcp: %s", out)
	}
}

func TestATokenVariableIsSentOnlyToItsServer(t *testing.T) {
	s, c, env, _ := withToken(t)
	reached := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.Write([]byte(`{"user":{}}`))
	}))
	t.Cleanup(other.Close)

	if code := c.Run("--url", other.URL, "me"); code != clikit.ExitUsage || !strings.Contains(c.Err.String(), "is not sent to "+other.URL) {
		t.Errorf("--url: exit %d: %s", code, c.Err)
	}
	if c.Run("--url", other.URL, "doctor"); !strings.Contains(c.Out.String(), "is not sent to") || reached != 1 {
		t.Errorf("doctor sent more than its request without a token (%d): %s", reached, c.Out)
	}
	if code := c.Run("--url", s.URL, "me"); code != clikit.ExitOK {
		t.Errorf("--url with the same server: exit %d: %s", code, c.Err)
	}
	// The saved address doesn't say where the token is from either.
	delete(env, "EXAMPLE_APP_URL")
	if code := c.Run("me"); code != clikit.ExitUsage {
		t.Errorf("saved address: exit %d: %s", code, c.Err)
	}

	// Same host, another port: net/http would send the token along.
	reached = 0
	env["EXAMPLE_APP_URL"] = s.URL
	s.Handle("GET /api/v1/status/302", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	})
	if code := c.Run("items", "status", "302"); code != clikit.ExitError || reached != 0 {
		t.Errorf("redirect: exit %d, reached %d: %s", code, reached, c.Err)
	}
}

// A server that repeats the token doesn't get it printed.
func TestATokenIsRemovedFromEveryError(t *testing.T) {
	s, c, _, token := withToken(t)
	for path, answer := range map[string]string{
		"1": `{"error":"` + token + `","code":"` + token + `","hint":"` + token + `","issues":[{"path":"` + token + `","message":["` + token + `"]}]}`,
		"2": strings.Repeat("x", 190) + token, // cut in the middle of it
	} {
		s.Handle("GET /api/v1/status/"+path, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			w.Write([]byte(answer))
		})
		for _, format := range []string{"--json", "--text"} {
			code := c.Run("items", "status", path, "--verbose", format)
			if said := c.Out.String() + c.Err.String(); code != clikit.ExitValidation || strings.Contains(said, token[:9]) {
				t.Errorf("exit %d: %s", code, said)
			}
		}
	}
	if c.Run("items", token); strings.Contains(c.Err.String(), token) {
		t.Errorf("a wrong command printed it: %s", c.Err)
	}
}
