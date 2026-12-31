package clikit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// On macOS the access and refresh tokens are kept in the Keychain, through
// /usr/bin/security. The config file keeps the address and the device name,
// and says that the tokens are elsewhere. A secret never goes in a process's
// arguments, where other programs can see it: adding an item writes the whole
// command to `security -i` on its standard input.
//
// Windows and Linux work the same way with their own keyrings (keyring.go).
//
// Tokens in the file take precedence over the Keychain item. That is how a
// sign-in saved by an earlier version is found (and then moved), and how one
// refreshed where the Keychain can't be written is not lost.

// SecurityRunner runs macOS `security` with args, writing stdin to it, and
// returns what it printed and its exit status. err is for a command that did
// not run or did not finish.
type SecurityRunner func(stdin string, args ...string) (stdout string, exit int, err error)

const (
	securityPath    = "/usr/bin/security"
	securityTimeout = time.Minute // a person may be asked to unlock the Keychain
	// `security -i` reads a line into 4096 bytes. A longer one would be cut and
	// the rest read as another command, so it is never sent.
	securityMaxLine = 4000
	// errSecItemNotFound as an exit status.
	securityNotFound = 44
)

// systemSecurity is the runner for this machine, or nil where there is no
// Keychain. Only Main uses it, so a test that builds an App never reaches the
// real Keychain.
func systemSecurity() SecurityRunner {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if _, err := os.Stat(securityPath); err != nil {
		return nil
	}
	return execSecurity(securityPath, securityTimeout)
}

func execSecurity(path string, timeout time.Duration) SecurityRunner {
	return func(stdin string, args ...string) (string, int, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Stdin = strings.NewReader(stdin)
		var out bytes.Buffer
		cmd.Stdout = &out // stderr is dropped: it can repeat what was written
		cmd.WaitDelay = time.Second
		err := cmd.Run()
		if ctx.Err() != nil {
			return "", -1, fmt.Errorf("`security` did not answer within %s", timeout)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out.String(), exit.ExitCode(), nil
		}
		if err != nil {
			return "", -1, fmt.Errorf("running `security`: %w", err)
		}
		return out.String(), 0, nil
	}
}

// keychainItem is the secret half of a sign-in. URL is the file's, so tokens
// are never used with a server other than the one they were saved for.
type keychainItem struct {
	URL          string `json:"url,omitempty"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

var (
	errNotInKeychain = errors.New("there is no sign-in in the keyring")
	errBadItem       = errors.New("its item can't be read")
)

// keychainService names the item's service; the account is the config file's
// path, so each config folder has its own.
func (a *App) keychainService() string { return a.clientID() }

func (a *App) keychainAccount() (string, error) {
	p, err := a.configPath()
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

func securityFailed(exit int) error {
	switch exit {
	case 36:
		return errors.New("it is locked, and nobody can be asked to unlock it here")
	case 51:
		return errors.New("access was refused")
	case 128:
		return errors.New("the request was cancelled")
	}
	return fmt.Errorf("`security` exited %d", exit)
}

// securityKeyring is the Keychain through `security`. Items are base64, which
// needs no quoting and comes back from `-w` as it was written.
type securityKeyring struct{ run SecurityRunner }

func (securityKeyring) label() string  { return "the macOS Keychain" }
func (securityKeyring) remedy() string { return "Unlock it (`security unlock-keychain`)" }

func (k securityKeyring) get(service, account string) ([]byte, error) {
	out, exit, err := k.run("", "find-generic-password", "-a", account, "-s", service, "-w")
	switch {
	case err != nil:
		return nil, err
	case exit == securityNotFound:
		return nil, errNotInKeychain
	case exit != 0:
		return nil, securityFailed(exit)
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		return nil, errBadItem
	}
	return b, nil
}

// quoteSecurity quotes an argument for a line of `security -i`.
func quoteSecurity(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (k securityKeyring) set(service, account string, secret []byte) error {
	if strings.ContainsAny(account, "\r\n\x00") {
		return errors.New("the config folder's name has a line break")
	}
	line := "add-generic-password -U -a " + quoteSecurity(account) + " -s " + quoteSecurity(service) +
		" -w " + base64.StdEncoding.EncodeToString(secret) + "\n"
	if len(line) > securityMaxLine {
		return errors.New("the tokens are too long for `security` to take on standard input")
	}
	_, exit, err := k.run(line, "-i")
	if err != nil {
		return err
	}
	if exit != 0 {
		return securityFailed(exit)
	}
	return nil
}

func (k securityKeyring) delete(service, account string) error {
	_, exit, err := k.run("", "delete-generic-password", "-a", account, "-s", service)
	switch {
	case err != nil:
		return err
	case exit != 0 && exit != securityNotFound:
		return securityFailed(exit)
	}
	return nil
}

func (a *App) keychainRead() (keychainItem, error) {
	var item keychainItem
	k := a.keyring()
	if k == nil {
		return item, errors.New("this system has no Keychain")
	}
	account, err := a.keychainAccount()
	if err != nil {
		return item, err
	}
	b, err := k.get(a.keychainService(), account)
	if err != nil {
		return item, err
	}
	if json.Unmarshal(b, &item) != nil {
		return keychainItem{}, errBadItem
	}
	return item, nil
}

// keychainWrite saves the item and reads it back, so tokens leave the file
// only once the keyring is known to hold them.
func (a *App) keychainWrite(item keychainItem) error {
	account, err := a.keychainAccount()
	if err != nil {
		return err
	}
	b, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if err := a.keyring().set(a.keychainService(), account, b); err != nil {
		return err
	}
	got, err := a.keychainRead()
	if err != nil {
		return err
	}
	if got != item {
		return errors.New("it did not keep what was written")
	}
	return nil
}

func (a *App) keychainDelete() error {
	account, err := a.keychainAccount()
	if err != nil {
		return err
	}
	return a.keyring().delete(a.keychainService(), account)
}

// noKeychainReason says why a sign-in would not be moved to or newly saved in
// the Keychain, or "" if it would.
func (a *App) noKeychainReason() string {
	switch {
	case a.keyring() == nil:
		return "this system has no Keychain"
	case a.Getenv("SSH_CONNECTION") != "" || a.Getenv("SSH_TTY") != "":
		return "this is an SSH session"
	case a.Getenv("CI") != "":
		return "this is a CI job"
	}
	return ""
}

// readSignIn is the config file with the tokens filled in from the Keychain
// when they are kept there. Callers hold the sign-in lock.
func (a *App) readSignIn() (fileConfig, error) {
	file, err := a.loadFile()
	if err != nil || file.Keychain == "" || file.hasTokens() {
		a.addSecret(file.AccessToken, file.RefreshToken)
		return file, err
	}
	item, err := a.keychainRead()
	if errors.Is(err, errNotInKeychain) || (err == nil && item.URL != file.URL) {
		return file, &cliError{Message: "Not signed in: " + a.keyringLabel() + " has no sign-in for this server. Run: " + a.cfg.Name + " login", code: ExitAuth}
	}
	if err != nil {
		return file, &cliError{Message: fmt.Sprintf("The sign-in is in %s, which can't be used: %v. %s and try again, or run `%s login` to sign in again.", a.keyringLabel(), err, a.keyringRemedy(), a.cfg.Name), code: ExitAuth}
	}
	file.AccessToken, file.RefreshToken, file.inKeychain = item.AccessToken, item.RefreshToken, true
	a.addSecret(file.AccessToken, file.RefreshToken)
	return file, nil
}

// storeSignIn saves a sign-in: the tokens in the Keychain when it can be used,
// otherwise in the file as before. c.Keychain says an item may already exist.
// Callers hold the sign-in lock.
func (a *App) storeSignIn(c *fileConfig) error {
	c.inKeychain = false
	had := c.Keychain != ""
	// A sign-in that is already there stays there if the Keychain still works.
	if a.keyring() != nil && (had || a.noKeychainReason() == "") {
		err := a.keychainWrite(keychainItem{URL: c.URL, AccessToken: c.AccessToken, RefreshToken: c.RefreshToken})
		if err == nil {
			file := *c
			file.AccessToken, file.RefreshToken, file.Keychain = "", "", a.keychainService()
			if err := a.saveFile(file); err != nil {
				return err
			}
			c.Keychain, c.inKeychain = file.Keychain, true
			return nil
		}
		a.keychainErr = err
	}
	// The file. An item that can't be removed is remembered, so logout tries again.
	if had && a.keyring() != nil && a.keychainDelete() == nil {
		c.Keychain = ""
	}
	return a.saveFile(*c)
}

// openSignIn reads the sign-in for use, first moving tokens an earlier version
// left in the file to the Keychain.
func (a *App) openSignIn() (fileConfig, error) {
	defer a.lockSignIn()()
	file, err := a.readSignIn()
	if err == nil && file.hasTokens() && !file.inKeychain && a.noKeychainReason() == "" {
		file = a.moveToKeychain(file)
	}
	return file, err
}

// moveToKeychain returns the sign-in as it is now kept. If it can't be moved,
// the file is not written at all and works as it did.
func (a *App) moveToKeychain(file fileConfig) fileConfig {
	item := keychainItem{URL: file.URL, AccessToken: file.AccessToken, RefreshToken: file.RefreshToken}
	if err := a.keychainWrite(item); err != nil {
		a.keychainErr = err
		return file
	}
	// An earlier version takes no lock: it may have saved newer tokens while
	// the Keychain was being written. Those stay, and are moved next time.
	now, err := a.loadFile()
	if err != nil || now.URL != file.URL || now.AccessToken != file.AccessToken || now.RefreshToken != file.RefreshToken {
		return file
	}
	moved := now
	moved.AccessToken, moved.RefreshToken, moved.Keychain = "", "", a.keychainService()
	if a.saveFile(moved) != nil {
		return file
	}
	file.Keychain, file.inKeychain = moved.Keychain, true
	return file
}
