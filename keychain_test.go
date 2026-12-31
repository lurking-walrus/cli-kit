package clikit_test

import (
	"encoding/base64"
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	clikit "github.com/lurking-walrus/cli-kit"
	"github.com/lurking-walrus/cli-kit/clikittest"
)

// fakeKeychain stands in for macOS `security`. It keeps items in memory and
// records every command line, so a test can prove no token was in one.
type fakeKeychain struct {
	mu       sync.Mutex
	items    map[string]string
	argv     []string
	writes   int
	exit     int  // answer every command with this status
	forget   bool // say an item was added without keeping it
	onWrite  func()
	lastLine string
}

func newKeychain() *fakeKeychain { return &fakeKeychain{items: map[string]string{}} }

// words splits a line as `security -i` does: quotes group, backslash escapes.
func words(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, escaped, started := false, false, false
	for _, r := range strings.TrimSuffix(line, "\n") {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped, started = true, true
		case r == '"':
			quoted, started = !quoted, true
		case r == ' ' && !quoted:
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}

func (k *fakeKeychain) run(stdin string, args ...string) (string, int, error) {
	k.mu.Lock()
	k.argv = append(k.argv, strings.Join(args, " "))
	if len(args) == 1 && args[0] == "-i" {
		k.lastLine = stdin
		args = words(stdin)
	}
	hook := k.onWrite
	k.mu.Unlock()
	if args[0] == "add-generic-password" && hook != nil {
		hook()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.exit != 0 {
		return "", k.exit, nil
	}
	value := func(flag string) string {
		if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	id := value("-s") + "|" + value("-a")
	stored, found := k.items[id]
	switch args[0] {
	case "add-generic-password":
		k.writes++
		if !k.forget {
			k.items[id] = value("-w")
		}
		return "", 0, nil
	case "find-generic-password":
		if !found {
			return "", 44, nil
		}
		return stored + "\n", 0, nil
	case "delete-generic-password":
		if !found {
			return "", 44, nil
		}
		delete(k.items, id)
		return "", 0, nil
	}
	return "", 1, errors.New("unexpected command " + args[0])
}

// secret is what the one item holds, decoded.
func (k *fakeKeychain) secret(t *testing.T) string {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.items) != 1 {
		t.Fatalf("%d items in the Keychain", len(k.items))
	}
	for _, v := range k.items {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return ""
}

func (k *fakeKeychain) noTokenInArguments(t *testing.T) {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	encoded := []string{}
	for _, v := range k.items {
		encoded = append(encoded, v)
	}
	for _, line := range k.argv {
		for _, secret := range append(encoded, "clia_", "clir_") {
			if strings.Contains(line, secret) {
				t.Fatalf("a token in the arguments: %s", line)
			}
		}
	}
}

func fileText(t *testing.T, c *clikittest.CLI) string {
	t.Helper()
	b, err := os.ReadFile(c.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertNoTokensInFile(t *testing.T, c *clikittest.CLI) {
	t.Helper()
	if s := fileText(t, c); strings.Contains(s, "clia_") || strings.Contains(s, "clir_") {
		t.Fatalf("tokens in the file: %s", s)
	}
}

func keychainSignedIn(t *testing.T) (*clikittest.Server, *clikittest.CLI, *fakeKeychain) {
	t.Helper()
	s, c := setup(t)
	k := newKeychain()
	c.Security = k.run
	c.SignIn(s)
	return s, c, k
}

func run(t *testing.T, c *clikittest.CLI, want int, args ...string) {
	t.Helper()
	if code := c.Run(args...); code != want {
		t.Fatalf("%v: exit %d, want %d: %s", args, code, want, c.Err)
	}
}

func later(c *clikittest.CLI) {
	c.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
}

// another is a second process with the same config folder and Keychain.
func another(t *testing.T, c *clikittest.CLI, k *fakeKeychain) *clikittest.CLI {
	t.Helper()
	other := clikittest.NewCLI(t, testConfig(), nil)
	other.Dir, other.Getenv, other.Security = c.Dir, c.Getenv, k.run
	return other
}

func TestSignInIsKeptInTheKeychain(t *testing.T) {
	s, c, k := keychainSignedIn(t)

	assertNoTokensInFile(t, c)
	if got := k.secret(t); !strings.Contains(got, "clir_") || !strings.Contains(got, s.URL) {
		t.Fatalf("item %q", got)
	}
	if saved := c.SavedConfig(); saved["url"] != s.URL || saved["device"] == "" || saved["keychain"] != cliName+"-cli" {
		t.Fatalf("file %v", saved)
	}
	run(t, c, clikit.ExitOK, "whoami")
	if got := clikittest.Decode(t, c.Out); got["signInSource"] != "keychain" {
		t.Fatalf("whoami %v", got)
	}
	run(t, c, clikit.ExitOK, "whoami", "--text")
	if !strings.Contains(c.Out.String(), "kept in the macOS Keychain") {
		t.Fatalf("whoami %q", c.Out)
	}
	later(c)
	run(t, c, clikit.ExitOK, "--verbose", "me")
	if s.Refreshes() != 1 {
		t.Fatalf("%d refreshes", s.Refreshes())
	}
	assertNoTokensInFile(t, c)
	k.noTokenInArguments(t)
}

// earlier writes the config file as cli-kit 0.4 did.
func earlier(t *testing.T, s *clikittest.Server, c *clikittest.CLI) (refresh string) {
	t.Helper()
	access, refresh := s.Issue()
	old := `{"url":"` + s.URL + `","access_token":"` + access + `","refresh_token":"` + refresh +
		`","access_expires_at":"2099-01-01T00:00:00+02:00","refresh_expires_at":"2099-01-01T00:00:00Z","device":"Ada's laptop"}`
	if err := os.WriteFile(c.ConfigPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	return refresh
}

func TestAnEarlierSignInMovesToTheKeychain(t *testing.T) {
	s, c := setup(t)
	k := newKeychain()
	c.Security = k.run
	refresh := earlier(t, s, c)

	run(t, c, clikit.ExitOK, "whoami")
	if got := clikittest.Decode(t, c.Out); got["device"] != "Ada's laptop" || got["signInSource"] != "keychain" {
		t.Fatalf("whoami %v", got)
	}
	assertNoTokensInFile(t, c)
	if !strings.Contains(k.secret(t), refresh) || s.Refreshes() != 0 {
		t.Fatalf("not the same sign-in (%d refreshes)", s.Refreshes())
	}
	run(t, c, clikit.ExitOK, "me")
	if k.writes != 1 {
		t.Fatalf("written %d times", k.writes)
	}
	k.noTokenInArguments(t)
}

func TestTheFileIsKeptWhenTheKeychainCannotBeUsed(t *testing.T) {
	for name, fault := range map[string]func(*fakeKeychain){
		"locked":        func(k *fakeKeychain) { k.exit = 36 },
		"keeps nothing": func(k *fakeKeychain) { k.forget = true },
		"no Keychain":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			s, c := setup(t)
			k := newKeychain()
			if fault != nil {
				fault(k)
				c.Security = k.run
			}
			earlier(t, s, c)
			before := fileText(t, c)
			run(t, c, clikit.ExitOK, "whoami")
			if fileText(t, c) != before {
				t.Fatalf("file rewritten: %s", fileText(t, c))
			}
			s.ExpireAccess()
			run(t, c, clikit.ExitOK, "me")
			if c.SavedConfig()["refresh_token"] == "" || s.Refreshes() != 1 {
				t.Fatalf("refreshed sign-in not saved: %v", c.SavedConfig())
			}
		})
	}
}

func TestOverSSHAndInCITheFileIsUsed(t *testing.T) {
	for _, env := range []string{"SSH_CONNECTION", "SSH_TTY", "CI"} {
		t.Run(env, func(t *testing.T) {
			s := clikittest.NewServer(t, cliName)
			c := clikittest.NewCLI(t, testConfig(), map[string]string{env: "1"})
			k := newKeychain()
			c.Security = k.run
			c.SignIn(s)
			run(t, c, clikit.ExitOK, "whoami")
			if c.SavedConfig()["refresh_token"] == "" || len(k.argv) != 0 {
				t.Fatalf("Keychain used: %v", k.argv)
			}
			if got := clikittest.Decode(t, c.Out); got["signInSource"] != "file" {
				t.Fatalf("whoami %v", got)
			}
			if r, _ := doctor(t, c); r.status["credentials"] != "ok" || !strings.Contains(c.Out.String(), "not in the macOS Keychain") {
				t.Fatalf("doctor %s", c.Out)
			}
		})
	}
}

func TestDoctorSaysWhereTheSignInIs(t *testing.T) {
	_, c, k := keychainSignedIn(t)
	if r, code := doctor(t, c); code != clikit.ExitOK || r.status["credentials"] != "ok" || !strings.Contains(c.Out.String(), "saved in the macOS Keychain") {
		t.Fatalf("doctor %d %s", code, c.Out)
	}
	k.exit = 36
	if r, code := doctor(t, c); code != clikit.ExitError || r.status["sign-in"] != "fail" || !strings.Contains(c.Out.String(), "security unlock-keychain") {
		t.Fatalf("locked: %d %s", code, c.Out)
	}

	s2, c2 := setup(t)
	locked := newKeychain()
	locked.exit = 36
	c2.Security = locked.run
	c2.SignIn(s2)
	if r, _ := doctor(t, c2); r.status["credentials"] != "warn" {
		t.Fatalf("fallback: %s", c2.Out)
	}
}

func TestALockedKeychainSaysWhatToDoAndLoginRecovers(t *testing.T) {
	s, c, k := keychainSignedIn(t)
	k.exit = 36
	run(t, c, clikit.ExitAuth, "me")
	if !strings.Contains(c.Err.String(), "locked") || !strings.Contains(c.Err.String(), cliName+" login") {
		t.Fatalf("error %s", c.Err)
	}
	c.SignIn(s)
	run(t, c, clikit.ExitOK, "me")
	if c.SavedConfig()["refresh_token"] == "" {
		t.Fatal("not saved in the file")
	}
	// Once it opens again, the newer sign-in in the file wins and is moved.
	k.exit = 0
	run(t, c, clikit.ExitOK, "me")
	assertNoTokensInFile(t, c)
	run(t, c, clikit.ExitOK, "me")
}

func TestLogoutRemovesTheTokensFromBothPlaces(t *testing.T) {
	s, c, k := keychainSignedIn(t)
	run(t, c, clikit.ExitOK, "logout")
	if clikittest.Decode(t, c.Out)["revoked"] != true || len(s.Revoked()) != 1 || len(k.items) != 0 {
		t.Fatalf("revoked %v, items %d", s.Revoked(), len(k.items))
	}
	if saved := c.SavedConfig(); saved["refresh_token"] != "" || saved["keychain"] != "" {
		t.Fatalf("file %v", saved)
	}
	run(t, c, clikit.ExitAuth, "whoami")

}

// A write that was not kept leaves the sign-in in the file beside the old
// item; logout removes both.
func TestLogoutRemovesALeftoverItem(t *testing.T) {
	s, c, k := keychainSignedIn(t)
	earlier(t, s, c)
	run(t, c, clikit.ExitOK, "logout")
	if len(k.items) != 0 || c.SavedConfig()["refresh_token"] != "" {
		t.Fatalf("items %d, file %v", len(k.items), c.SavedConfig())
	}
}

func TestLogoutThatCannotEmptyTheKeychainSaysSo(t *testing.T) {
	_, c, k := keychainSignedIn(t)
	k.exit = 36
	run(t, c, clikit.ExitError, "logout")
	if c.SavedConfig()["keychain"] == "" || !strings.Contains(c.Err.String(), "logout` again") {
		t.Fatalf("forgot the item: %v %s", c.SavedConfig(), c.Err)
	}
	k.exit = 0
	run(t, c, clikit.ExitOK, "logout")
	if len(k.items) != 0 {
		t.Fatal("still there")
	}
}

func TestProcessesRefreshingAtOnceKeepOneGoodSignIn(t *testing.T) {
	for _, moved := range []bool{true, false} {
		t.Run(map[bool]string{true: "from the Keychain", false: "from an earlier file"}[moved], func(t *testing.T) {
			s, c := setup(t)
			k := newKeychain()
			if moved {
				c.Security = k.run
				c.SignIn(s)
			} else {
				earlier(t, s, c)
			}
			s.ExpireAccess()
			// Slow writes widen the gap one process could slip into.
			k.onWrite = func() { time.Sleep(20 * time.Millisecond) }
			var wg sync.WaitGroup
			processes := make([]*clikittest.CLI, 6)
			for i := range processes {
				processes[i] = another(t, c, k)
			}
			for _, p := range processes {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if code := p.Run("me"); code != clikit.ExitOK {
						t.Errorf("exit %d: %s", code, p.Err)
					}
				}()
			}
			wg.Wait()
			p := another(t, c, k)
			s.ExpireAccess()
			run(t, p, clikit.ExitOK, "me")
			assertNoTokensInFile(t, p)
			if runtime.GOOS != "windows" && s.Refreshes() != 2 {
				t.Errorf("%d refreshes, want one per expiry", s.Refreshes())
			}
		})
	}
}

// cli-kit 0.4 takes no lock, so one still running may save while we move.
func TestANewerSaveFromAnEarlierVersionIsNotOverwritten(t *testing.T) {
	s, c := setup(t)
	k := newKeychain()
	c.Security = k.run
	earlier(t, s, c)
	var newer string
	k.onWrite = func() {
		k.onWrite = nil
		newer = earlier(t, s, c)
	}
	run(t, c, clikit.ExitOK, "me")
	if c.SavedConfig()["refresh_token"] != newer {
		t.Fatalf("newer sign-in lost: %v", c.SavedConfig())
	}
	run(t, c, clikit.ExitOK, "me")
	assertNoTokensInFile(t, c)
	if !strings.Contains(k.secret(t), newer) {
		t.Fatal("newer sign-in not moved")
	}
}

func TestKeychainTokensGoOnlyToTheirOwnServer(t *testing.T) {
	s, c, _ := keychainSignedIn(t)
	other := clikittest.NewServer(t, cliName)
	b := strings.Replace(fileText(t, c), s.URL, other.URL, 1)
	if err := os.WriteFile(c.ConfigPath(), []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, c, clikit.ExitAuth, "me")
}

func TestATokenFromTheEnvironmentLeavesTheKeychainAlone(t *testing.T) {
	s := clikittest.NewServer(t, cliName)
	token, _ := s.Issue()
	cfg := testConfig()
	cfg.TokenEnv = "EXAMPLE_APP_TOKEN"
	c := clikittest.NewCLI(t, cfg, map[string]string{"EXAMPLE_APP_TOKEN": token, "EXAMPLE_APP_URL": s.URL})
	k := newKeychain()
	c.Security = k.run
	earlier(t, s, c)
	run(t, c, clikit.ExitOK, "me")
	if len(k.argv) != 0 || c.SavedConfig()["refresh_token"] == "" {
		t.Fatalf("saved sign-in touched: %v", k.argv)
	}
}
