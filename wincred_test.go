package clikit_test

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	clikit "github.com/lurking-walrus/cli-kit"
	"github.com/lurking-walrus/cli-kit/clikittest"
)

// fakeCredentials stands in for Windows Credential Manager, including its
// limit on an entry's size.
type fakeCredentials struct {
	entries map[string][]byte
	fail    error
}

func (f *fakeCredentials) Read(target string) ([]byte, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	if b, ok := f.entries[target]; ok {
		return bytes.Clone(b), nil
	}
	return nil, clikit.ErrNotInKeyring
}

func (f *fakeCredentials) Write(target string, secret []byte) error {
	if f.fail != nil {
		return f.fail
	}
	if len(secret) > 2560 {
		return errors.New("the real one refuses this")
	}
	f.entries[target] = bytes.Clone(secret)
	return nil
}

func (f *fakeCredentials) Remove(target string) error {
	if f.fail != nil {
		return f.fail
	}
	delete(f.entries, target)
	return nil
}

func withCredentials(t *testing.T) (*clikittest.Server, *clikittest.CLI, *fakeCredentials) {
	t.Helper()
	s, c := setup(t)
	f := &fakeCredentials{entries: map[string][]byte{}}
	clikit.UseCredentialStore(c.App, f)
	return s, c, f
}

func TestSignInIsKeptInCredentialManager(t *testing.T) {
	s, c, f := withCredentials(t)
	c.SignIn(s)
	assertNoTokensInFile(t, c)
	if len(f.entries) != 1 {
		t.Fatalf("%d entries", len(f.entries))
	}
	run(t, c, clikit.ExitOK, "whoami", "--text")
	if !strings.Contains(c.Out.String(), "kept in Windows Credential Manager") {
		t.Fatalf("whoami %q", c.Out)
	}
	later(c)
	run(t, c, clikit.ExitOK, "me")
	assertNoTokensInFile(t, c)
	run(t, c, clikit.ExitOK, "logout")
	if len(f.entries) != 0 {
		t.Fatal("still there")
	}
}

func TestASignInTooLongForCredentialManagerStaysInTheFile(t *testing.T) {
	s, c, f := withCredentials(t)
	refresh := earlier(t, s, c)
	long := strings.Replace(fileText(t, c), `"refresh_token":"`, `"refresh_token":"`+strings.Repeat("x", 2600), 1)
	writeConfig(t, c, long)
	run(t, c, clikit.ExitOK, "whoami")
	if len(f.entries) != 0 {
		t.Fatalf("%d entries", len(f.entries))
	}
	if saved := c.SavedConfig(); saved["refresh_token"] == "" || saved["keychain"] != "" {
		t.Fatalf("file %v (had %s)", saved, refresh)
	}
	if r, _ := doctor(t, c); r.status["credentials"] != "warn" || !strings.Contains(c.Out.String(), "holds 2560") {
		t.Fatalf("doctor %s", c.Out)
	}
}

// Login says why the file is used, once.
func TestLoginSaysWhyTheFileIsUsed(t *testing.T) {
	s, c, f := withCredentials(t)
	f.fail = errors.New("it is not available")
	c.SignIn(s)
	msg := c.Err.String()
	if strings.Count(msg, "not in Windows Credential Manager") != 1 || !strings.Contains(msg, "it is not available") {
		t.Fatalf("stderr %q", msg)
	}
	if strings.Contains(msg, "clia_") || strings.Contains(msg, "clir_") {
		t.Fatalf("a token in the message: %q", msg)
	}
	run(t, c, clikit.ExitOK, "me")
	if c.Err.Len() != 0 {
		t.Fatalf("said again: %q", c.Err)
	}
}

func writeConfig(t *testing.T, c *clikittest.CLI, text string) {
	t.Helper()
	if err := os.WriteFile(c.ConfigPath(), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
