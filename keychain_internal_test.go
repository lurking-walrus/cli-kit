//go:build unix

package clikit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real runner, against a script in place of /usr/bin/security: the secret
// must arrive on standard input and nowhere else.
func TestTheRunnerPassesSecretsOnStandardInput(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "security")
	body := "#!/bin/sh\necho \"$@\" >'" + dir + "/args'\ncat >'" + dir + "/stdin'\necho out\necho noise >&2\nexit 36\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	out, exit, err := execSecurity(script, 10*time.Second)("add-generic-password -w hidden\n", "-i")
	if err != nil || exit != 36 || out != "out\n" {
		t.Fatalf("%q %d %v", out, exit, err)
	}
	args, _ := os.ReadFile(dir + "/args")
	stdin, _ := os.ReadFile(dir + "/stdin")
	if string(args) != "-i\n" || string(stdin) != "add-generic-password -w hidden\n" {
		t.Fatalf("args %q stdin %q", args, stdin)
	}
}

func TestTheRunnerGivesUpOnAPromptNobodyAnswers(t *testing.T) {
	script := filepath.Join(t.TempDir(), "security")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execSecurity(script, 100*time.Millisecond)(""); err == nil {
		t.Fatal("no timeout")
	}
}

func TestALineTooLongForSecurityIsNeverSent(t *testing.T) {
	a := testApp(map[string]string{"MY_APP_CONFIG_DIR": t.TempDir()})
	a.Security = func(string, ...string) (string, int, error) {
		t.Fatal("sent")
		return "", 0, nil
	}
	if err := a.keychainWrite(keychainItem{AccessToken: strings.Repeat("a", 4000)}); err == nil {
		t.Fatal("accepted")
	}
}

func TestNewLeavesTheKeychainAlone(t *testing.T) {
	if New(Config{Name: "my-app"}).Security != nil {
		t.Fatal("a test would reach the real Keychain")
	}
}
