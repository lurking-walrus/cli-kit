package clikit

import "time"

// The keyrings Main would set, for tests to point somewhere safe.

func UseSecretService(a *App, address string, timeout time.Duration) {
	a.system = secretService{address: address, timeout: timeout}
}

func UseCredentialStore(a *App, store CredentialStore) { a.system = wincredKeyring{exported{store}} }

func UseSystemKeyring(a *App) { a.system = systemKeyring(a.Getenv) }

type CredentialStore interface {
	Read(target string) ([]byte, error)
	Write(target string, secret []byte) error
	Remove(target string) error
}

var ErrNotInKeyring = errNotInKeychain

type exported struct{ s CredentialStore }

func (e exported) read(t string) ([]byte, error)  { return e.s.Read(t) }
func (e exported) write(t string, b []byte) error { return e.s.Write(t, b) }
func (e exported) remove(t string) error          { return e.s.Remove(t) }
