//go:build linux || windows

package clikit_test

import (
	"os"
	"runtime"
	"strings"
	"testing"

	clikit "github.com/lurking-walrus/cli-kit"
	"github.com/lurking-walrus/cli-kit/clikittest"
)

// The whole round trip against this machine's keyring. It runs only with
// CLI_KIT_TEST_KEYRING set, and writes one entry, for the service
// "cli-kit-keyring-test-cli" and a temporary folder, which logout removes.
func TestRealKeyring(t *testing.T) {
	if os.Getenv("CLI_KIT_TEST_KEYRING") == "" {
		t.Skip("set CLI_KIT_TEST_KEYRING=1 to use this machine's keyring")
	}
	const name = "cli-kit-keyring-test"
	cfg := testConfig()
	cfg.Name = name
	s := clikittest.NewServer(t, name)
	c := clikittest.NewCLI(t, cfg, map[string]string{
		"DBUS_SESSION_BUS_ADDRESS": os.Getenv("DBUS_SESSION_BUS_ADDRESS"),
		"XDG_RUNTIME_DIR":          os.Getenv("XDG_RUNTIME_DIR"),
	})
	t.Cleanup(func() { c.Run("logout") })

	// An earlier sign-in, in the file only, is moved.
	refresh := earlier(t, s, c)
	clikit.UseSystemKeyring(c.App)
	run(t, c, clikit.ExitOK, "whoami")
	if got := clikittest.Decode(t, c.Out); got["signInSource"] != "keychain" {
		r, _ := doctor(t, c)
		t.Fatalf("not moved: %v %s", r, c.Out)
	}
	assertNoTokensInFile(t, c)
	if s.Refreshes() != 0 {
		t.Fatalf("%d refreshes", s.Refreshes())
	}
	// Refreshed tokens replace the entry.
	s.ExpireAccess()
	later(c)
	run(t, c, clikit.ExitOK, "me")
	run(t, c, clikit.ExitOK, "me")
	assertNoTokensInFile(t, c)
	if strings.Contains(fileText(t, c), refresh) {
		t.Fatal("old token in the file")
	}
	run(t, c, clikit.ExitOK, "logout")
	c.SignIn(s)
	assertNoTokensInFile(t, c)
	run(t, c, clikit.ExitOK, "logout")
	run(t, c, clikit.ExitAuth, "whoami")

	// Past Credential Manager's limit the sign-in goes to the file. The Secret
	// Service has no such limit.
	writeConfig(t, c, `{"url":"`+s.URL+`","access_token":"`+strings.Repeat("x", 3000)+
		`","refresh_token":"r","access_expires_at":"2099-01-01T00:00:00Z","refresh_expires_at":"2099-01-01T00:00:00Z"}`)
	c.Run("me")
	if inFile := c.SavedConfig()["access_token"] != ""; inFile != (runtime.GOOS == "windows") {
		t.Fatalf("long sign-in in the file: %v", inFile)
	}
}
