package clikit

import (
	"errors"
	"fmt"
)

// A keyring is where one system keeps secrets: the macOS Keychain
// (keychain.go), Windows Credential Manager (wincred.go) or the Linux Secret
// Service (secretservice.go). None of them ever asks a person to unlock
// anything on Windows or Linux, so a run nobody is watching can't hang there.
type keyring interface {
	// label names it in messages, and remedy says what to do when it can't be
	// used.
	label() string
	remedy() string
	// get returns errNotInKeychain when there is no item.
	get(service, account string) ([]byte, error)
	set(service, account string, secret []byte) error
	// delete succeeds when there is no item.
	delete(service, account string) error
}

// errNoKeyring marks a system that has no keyring here at all, which is not a
// fault to fix.
var errNoKeyring = errors.New("there is no keyring here")

// keyring is the one in use, or nil: the config file is then the only place.
func (a *App) keyring() keyring {
	if a.Security != nil {
		return securityKeyring{a.Security}
	}
	return a.system
}

// keyringLabel names the keyring in a message.
func (a *App) keyringLabel() string {
	if k := a.keyring(); k != nil {
		return k.label()
	}
	return "the Keychain"
}

func (a *App) keyringRemedy() string {
	if k := a.keyring(); k != nil {
		return k.remedy()
	}
	return "Run this where the sign-in was made"
}

// tellWhereSignInIs says once, at login, that the tokens went to the file on a
// system whose keyring they would otherwise be in.
func (a *App) tellWhereSignInIs(c *fileConfig) {
	if c.inKeychain || a.keyring() == nil {
		return
	}
	reason := a.noKeychainReason()
	if reason == "" && a.keychainErr != nil {
		reason = a.keychainErr.Error()
	}
	path, err := a.configPath()
	if reason == "" || err != nil {
		return
	}
	fmt.Fprintf(a.Stderr, "The sign-in is saved in %s, a file only you can read, not in %s: %s.\n", path, a.keyringLabel(), reason)
}
