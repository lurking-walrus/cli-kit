package clikit_test

import (
	"bytes"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	clikit "github.com/lurking-walrus/cli-kit"
	"github.com/lurking-walrus/cli-kit/clikittest"
)

// itemsConfig adds a destructive operation and one that supports a dry run.
func itemsConfig() clikit.Config {
	cfg := testConfig()
	id := []clikit.Param{{Name: "id", Help: "the item", Required: true, Positional: true}}
	cfg.Operations = append(cfg.Operations,
		clikit.Operation{
			Command: "items delete", Tool: "items_delete", Summary: "Delete an item", Description: "Delete.",
			Destructive: true, DryRun: true, Params: id,
			Call: func(c *clikit.Client, in map[string]any) ([]byte, error) {
				return c.Do("DELETE", "/items/1", nil)
			},
		},
		clikit.Operation{
			Command: "items status", Tool: "items_status", Summary: "Answer with a status", Description: "Test.",
			ReadOnly: true, Params: id, Output: map[string]any{"type": "object"},
			Call: func(c *clikit.Client, in map[string]any) ([]byte, error) {
				return c.Do("GET", "/status/"+in["id"].(string), nil)
			},
		},
	)
	return cfg
}

// itemsApp is signed in to a server that records deletes and dry runs.
func itemsApp(t *testing.T, honoursDryRun bool) (s *clikittest.Server, c *clikittest.CLI, deletes, dryRuns *int) {
	t.Helper()
	s = clikittest.NewServer(t, cliName)
	deletes, dryRuns = new(int), new(int)
	s.Handle("DELETE /api/v1/items/1", func(w http.ResponseWriter, r *http.Request) {
		if honoursDryRun && r.Header.Get("Dry-Run") == "true" {
			*dryRuns++
			w.Header().Set("Dry-Run", "true")
		} else {
			*deletes++
		}
		w.Write([]byte(`{"ok":true}`))
	})
	for _, status := range []struct {
		path string
		code int
	}{{"401", 401}, {"403", 403}, {"404", 404}, {"409", 409}, {"412", 412}, {"422", 422}, {"429", 429}, {"500", 500}} {
		s.Handle("GET /api/v1/status/"+status.path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(status.code)
			w.Write([]byte(`{"error":"no"}`))
		})
	}
	c = clikittest.NewCLI(t, itemsConfig(), nil)
	c.SignIn(s)
	return s, c, deletes, dryRuns
}

func TestCheckPassesWithADestructiveOperation(t *testing.T) { clikittest.Check(t, itemsConfig()) }

func TestExitCodesTellFailuresApart(t *testing.T) {
	_, c, _, _ := itemsApp(t, true)
	for path, want := range map[string]int{
		"401": clikit.ExitAuth, "403": clikit.ExitForbidden, "404": clikit.ExitNotFound,
		"409": clikit.ExitConflict, "412": clikit.ExitConflict, "422": clikit.ExitValidation,
		"429": clikit.ExitRateLimited, "500": clikit.ExitError,
	} {
		if code := c.Run("items", "status", path); code != want {
			t.Errorf("%s: exit %d, want %d (%s)", path, code, want, c.Err)
		}
	}
	c.Run("items", "status", "429")
	if got := clikittest.Decode(t, c.Err); got["retryAfter"] != float64(30) {
		t.Errorf("retryAfter: %v", got)
	}
}

func TestServerErrorCodeAndHint(t *testing.T) {
	s, c := signedIn(t)
	for path, body := range map[string]string{
		"twofactor": `{"code":"two_factor_required","error":"two_factor_required","hint":"Set up two-factor in Settings."}`,
		"forbidden": `{"code":"forbidden","error":"no"}`,
		"newcode":   `{"code":"something_new","error":"no"}`,
	} {
		s.Handle("GET /api/v1/"+path, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(body))
		})
	}
	cfg := testConfig()
	for _, path := range []string{"twofactor", "forbidden", "newcode"} {
		cfg.Operations = append(cfg.Operations, clikit.Operation{
			Command: path, Tool: path, Summary: "s", Description: "d", ReadOnly: true,
			Call: func(cl *clikit.Client, _ map[string]any) ([]byte, error) { return cl.Do("GET", "/"+path, nil) },
		})
	}
	app := clikittest.NewCLI(t, cfg, nil)
	app.Dir, app.Getenv = c.Dir, c.Getenv // the sign-in saved above

	if code := app.Run("twofactor"); code != clikit.ExitAuth {
		t.Fatalf("two-factor: exit %d: %s", code, app.Err)
	}
	if got := clikittest.Decode(t, app.Err); got["code"] != "two_factor_required" || got["hint"] != "Set up two-factor in Settings." {
		t.Fatalf("error %v", got)
	}
	app.Run("twofactor", "--text")
	if !strings.Contains(app.Err.String(), "hint: Set up two-factor in Settings.") {
		t.Fatalf("text %q", app.Err)
	}
	res := mcpExchange(t, app, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"twofactor"}}`)
	if text := res[0]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(text, `"hint":"Set up`) {
		t.Fatalf("mcp %q", text)
	}
	for _, path := range []string{"forbidden", "newcode"} {
		if code := app.Run(path); code != clikit.ExitForbidden {
			t.Errorf("%s: exit %d", path, code)
		}
	}
}

// A busy or broken token endpoint is not a sign-out.
func TestRefreshFailureThatIsNotARefusalKeepsItsOwnExitCode(t *testing.T) {
	for status, want := range map[int]int{429: clikit.ExitRateLimited, 500: clikit.ExitError} {
		s, c := signedIn(t)
		c.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
		real := c.HTTP.Transport
		c.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/v1/oauth/token" {
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: body(`{"error":"busy"}`)}, nil
			}
			if real != nil {
				return real.RoundTrip(r)
			}
			return http.DefaultTransport.RoundTrip(r)
		})
		if code := c.Run("me"); code != want {
			t.Errorf("%d: exit %d, want %d (%s)", status, code, want, c.Err)
		}
		if strings.Contains(c.Err.String(), "signed out") || len(s.Revoked()) != 0 {
			t.Errorf("%d reported as a sign-out: %s", status, c.Err)
		}
	}
}

func TestDestructiveCommandNeedsYesWhenNobodyCanBeAsked(t *testing.T) {
	_, c, deletes, _ := itemsApp(t, true)
	if code := c.Run("items", "delete", "1"); code != clikit.ExitUsage || *deletes != 0 {
		t.Fatalf("exit %d, %d deletes: %s", code, *deletes, c.Err)
	}
	if !strings.Contains(c.Err.String(), "--yes") {
		t.Fatalf("the flag isn't named: %s", c.Err)
	}
	if code := c.Run("items", "delete", "1", "--yes"); code != clikit.ExitOK || *deletes != 1 {
		t.Fatalf("exit %d, %d deletes: %s", code, *deletes, c.Err)
	}
}

func TestDestructiveCommandAsksAPerson(t *testing.T) {
	_, c, deletes, _ := itemsApp(t, true)
	c.StdinTTY = true
	for _, answer := range []string{"", "n\n", "no thanks\n"} {
		c.Stdin = strings.NewReader(answer)
		if code := c.Run("items", "delete", "1"); code != clikit.ExitUsage || *deletes != 0 {
			t.Fatalf("answer %q: exit %d, %d deletes", answer, code, *deletes)
		}
	}
	c.Stdin = strings.NewReader("y\n")
	if code := c.Run("items", "delete", "1"); code != clikit.ExitOK || *deletes != 1 {
		t.Fatalf("exit %d, %d deletes: %s", code, *deletes, c.Err)
	}
}

func TestDryRun(t *testing.T) {
	_, c, deletes, dryRuns := itemsApp(t, true)
	if code := c.Run("items", "delete", "1", "--dry-run"); code != clikit.ExitOK || *deletes != 0 || *dryRuns != 1 {
		t.Fatalf("exit %d, %d deletes, %d dry runs: %s", code, *deletes, *dryRuns, c.Err)
	}
	// A command that doesn't support it must not run for real.
	for _, args := range [][]string{{"me", "set-name", "x"}, {"logout"}, {"login"}, {"update"}} {
		if code := c.Run(append(args, "--dry-run")...); code != clikit.ExitUsage {
			t.Errorf("%v --dry-run: exit %d", args, code)
		}
	}
	if c.SavedConfig()["refresh_token"] == "" {
		t.Fatal("logout --dry-run signed out")
	}
}

func TestDryRunTheServerIgnoresIsAnError(t *testing.T) {
	_, c, deletes, _ := itemsApp(t, false)
	if code := c.Run("items", "delete", "1", "--dry-run"); code != clikit.ExitError || *deletes != 1 {
		t.Fatalf("exit %d, %d deletes", code, *deletes)
	}
	if !strings.Contains(c.Err.String(), "may have been made") {
		t.Fatalf("stderr %s", c.Err)
	}
}

func TestMCPMarksDestructiveToolsAndSupportsDryRun(t *testing.T) {
	_, c, deletes, dryRuns := itemsApp(t, true)
	res := mcpExchange(t, c,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"items_delete","arguments":{"id":"1","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"me_set_name","arguments":{"name":"x","dry_run":true}}}`,
	)
	for _, raw := range res[0]["result"].(map[string]any)["tools"].([]any) {
		tool := raw.(map[string]any)
		destructive := tool["annotations"].(map[string]any)["destructiveHint"] == true
		if destructive != (tool["name"] == "items_delete") {
			t.Errorf("%v: destructiveHint %v", tool["name"], destructive)
		}
	}
	if *dryRuns != 1 || *deletes != 0 {
		t.Fatalf("%d dry runs, %d deletes: %v", *dryRuns, *deletes, res[1])
	}
	if res[2]["result"].(map[string]any)["isError"] != true {
		t.Fatalf("dry_run accepted by a tool without it: %v", res[2])
	}
}

func TestSchema(t *testing.T) {
	_, c, _, _ := itemsApp(t, true)
	if code := c.Run("schema", "items", "delete"); code != clikit.ExitOK {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
	got := clikittest.Decode(t, c.Out)
	input := got["input"].(map[string]any)
	props := input["properties"].(map[string]any)
	if got["destructive"] != true || got["dryRun"] != true || props["id"] == nil || props["dry_run"] == nil ||
		input["required"].([]any)[0] != "id" {
		t.Fatalf("schema %v", got)
	}
	c.Run("schema", "items", "status")
	if got := clikittest.Decode(t, c.Out); got["output"] == nil || got["readOnly"] != true {
		t.Fatalf("schema %v", got)
	}
	c.Run("schema", "login")
	if got := clikittest.Decode(t, c.Out); got["input"].(map[string]any)["properties"].(map[string]any)["no-browser"] == nil {
		t.Fatalf("schema %v", got)
	}
	if code := c.Run("schema", "nope"); code != clikit.ExitUsage {
		t.Fatalf("exit %d", code)
	}
}

func TestHelpForATwoWordCommand(t *testing.T) {
	_, c := setup(t)
	if code := c.Run("help", "me", "set-name", "--text"); code != clikit.ExitOK {
		t.Fatalf("exit %d: %s", code, c.Err)
	}
}

func TestCompletionScripts(t *testing.T) {
	c := clikittest.NewCLI(t, itemsConfig(), nil)
	for shell, check := range map[string][]string{"bash": {"bash", "-n"}, "zsh": {"zsh", "-n"}, "fish": {"fish", "--no-execute"}, "powershell": nil} {
		if code := c.Run("completion", shell); code != clikit.ExitOK {
			t.Fatalf("%s: exit %d: %s", shell, code, c.Err)
		}
		script := c.Out.String()
		if !strings.Contains(script, "items") || !strings.Contains(script, "--no-browser") {
			t.Fatalf("%s: %s", shell, script)
		}
		if check == nil {
			continue
		}
		if _, err := exec.LookPath(check[0]); err != nil {
			t.Logf("%s not installed: syntax not checked", check[0])
			continue
		}
		cmd := exec.Command(check[0], check[1:]...)
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", shell, err, out)
		}
	}
	if code := c.Run("completion", "tcsh"); code != clikit.ExitUsage {
		t.Fatalf("exit %d", code)
	}
}

func TestBashCompletionCompletes(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	c := clikittest.NewCLI(t, itemsConfig(), nil)
	c.Run("completion", "bash")
	script := c.Out.String()
	complete := func(words ...string) []string {
		quoted := make([]string, len(words))
		for i, w := range words {
			quoted[i] = "'" + w + "'"
		}
		var out bytes.Buffer
		cmd := exec.Command(bash)
		cmd.Stdin = strings.NewReader(script + "\nCOMP_WORDS=(" + strings.Join(quoted, " ") + ")\nCOMP_CWORD=" +
			string(rune('0'+len(words)-1)) + "\n_example_app_complete\nprintf '%s\\n' \"${COMPREPLY[@]}\"\n")
		cmd.Stdout, cmd.Stderr = &out, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return strings.Fields(out.String())
	}
	for _, tc := range []struct {
		words []string
		want  string
	}{
		{[]string{cliName, "it"}, "items"},
		{[]string{cliName, "items", "d"}, "delete"},
		{[]string{cliName, "--url", "u", "items", "s"}, "status"},
		{[]string{cliName, "items", "delete", "7", "--y"}, "--yes"},
		{[]string{cliName, "help", "me", "s"}, "set-name"},
		{[]string{cliName, "completion", "z"}, "zsh"},
	} {
		if got := complete(tc.words...); !slices.Contains(got, tc.want) {
			t.Errorf("%v: got %v, want %s", tc.words, got, tc.want)
		}
	}
}

type report struct {
	ok     bool
	status map[string]string
}

func doctor(t *testing.T, c *clikittest.CLI, args ...string) (report, int) {
	t.Helper()
	code := c.Run(append([]string{"doctor"}, args...)...)
	got := clikittest.Decode(t, c.Out)
	r := report{ok: got["ok"] == true, status: map[string]string{}}
	for _, raw := range got["checks"].([]any) {
		check := raw.(map[string]any)
		r.status[check["name"].(string)] = check["status"].(string)
	}
	if c.Err.Len() != 0 {
		t.Errorf("stderr %q", c.Err)
	}
	return r, code
}

func TestDoctor(t *testing.T) {
	s, c := signedIn(t)
	r, code := doctor(t, c)
	if code != clikit.ExitOK || !r.ok {
		t.Fatalf("exit %d: %+v", code, r)
	}
	for _, name := range []string{"config", "credentials", "server", "clock", "sign-in", "version"} {
		if r.status[name] != "ok" {
			t.Errorf("%s: %q", name, r.status[name])
		}
	}
	saved := c.SavedConfig()
	if strings.Contains(c.Out.String(), saved["access_token"]) || strings.Contains(c.Out.String(), saved["refresh_token"]) {
		t.Fatal("doctor printed a token")
	}

	c.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	if r, code := doctor(t, c); code != clikit.ExitError || r.status["clock"] != "fail" {
		t.Fatalf("clock: exit %d %+v", code, r)
	}
	c.Now = time.Now

	s.RevokeAll()
	if r, code := doctor(t, c); code != clikit.ExitError || r.status["sign-in"] != "fail" {
		t.Fatalf("revoked: exit %d %+v", code, r)
	}
}

func TestDoctorWhenSignedOutOrBroken(t *testing.T) {
	s, c := setup(t)
	if r, code := doctor(t, c, "--url", s.URL); code != clikit.ExitError || r.status["sign-in"] != "fail" || r.status["server"] != "ok" {
		t.Fatalf("signed out: exit %d %+v", code, r)
	}
	if err := os.WriteFile(c.ConfigPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, _ := doctor(t, c, "--url", "http://127.0.0.1:1"); r.status["config"] != "fail" || r.status["server"] != "fail" {
		t.Fatalf("broken: %+v", r)
	}
}

func TestZshCompletionCompletes(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}
	c := clikittest.NewCLI(t, itemsConfig(), nil)
	c.Run("completion", "zsh")
	// Stand in for the completion system's builtins.
	cmd := exec.Command(zsh, "-f")
	cmd.Stdin = strings.NewReader("compdef() { }\ncompadd() { shift; print -l -- \"$@\" }\n" + c.Out.String() +
		"\nwords=(example-app --url u items delete 7 '')\nCURRENT=7\n_example_app_complete\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.Fields(string(out)); !slices.Contains(got, "--yes") || !slices.Contains(got, "--dry-run") {
		t.Fatalf("got %v", got)
	}
}

func TestConfirmationSaysWhetherItCanBeUndone(t *testing.T) {
	for undo, want := range map[string]string{
		"":                                "`" + cliName + " items delete` cannot be undone. Continue?",
		"It can be restored for 30 days.": "`" + cliName + " items delete`: It can be restored for 30 days. Continue?",
	} {
		cfg := itemsConfig()
		for i := range cfg.Operations {
			if cfg.Operations[i].Command == "items delete" {
				cfg.Operations[i].Undo = undo
			}
		}
		s := clikittest.NewServer(t, cliName)
		c := clikittest.NewCLI(t, cfg, nil)
		c.SignIn(s)
		c.StdinTTY = true
		c.Stdin = strings.NewReader("n\n")
		if code := c.Run("items", "delete", "1"); code != clikit.ExitUsage {
			t.Fatalf("undo %q: exit %d: %s", undo, code, c.Err)
		}
		if !strings.Contains(c.Err.String(), want) {
			t.Errorf("undo %q: asked %s", undo, c.Err)
		}
	}
}
