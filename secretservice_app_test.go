//go:build unix

package clikit_test

import (
	"strings"
	"testing"
	"time"

	clikit "github.com/lurking-walrus/cli-kit"
)

// With no D-Bus session, as on a server or in a container, the file is used as
// before, and login says so.
func TestWithNoSessionBusTheFileIsUsed(t *testing.T) {
	s, c := setup(t)
	clikit.UseSecretService(c.App, "", time.Second)
	c.SignIn(s)
	if !strings.Contains(c.Err.String(), "not in the system keyring: there is no keyring here: there is no D-Bus session") {
		t.Fatalf("stderr %q", c.Err)
	}
	run(t, c, clikit.ExitOK, "me")
	if c.Err.Len() != 0 || c.SavedConfig()["refresh_token"] == "" {
		t.Fatalf("%q %v", c.Err, c.SavedConfig())
	}
	if r, _ := doctor(t, c); r.status["credentials"] != "ok" {
		t.Fatalf("doctor %s", c.Out)
	}
	run(t, c, clikit.ExitOK, "logout")
}
