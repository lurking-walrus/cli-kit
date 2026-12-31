package clikit

import "fmt"

// wincredMaxSecret is CRED_MAX_CREDENTIAL_BLOB_SIZE. A sign-in longer than
// this is not split over several entries: it stays in the file.
const wincredMaxSecret = 5 * 512

// credentialStore is Windows Credential Manager's generic credentials, as
// wincred_windows.go calls them. read returns errNotInKeychain when there is no
// entry; remove succeeds then.
type credentialStore interface {
	read(target string) ([]byte, error)
	write(target string, secret []byte) error
	remove(target string) error
}

type wincredKeyring struct{ store credentialStore }

func (wincredKeyring) label() string { return "Windows Credential Manager" }

func (wincredKeyring) remedy() string {
	return "Run this from a session you signed in to Windows with"
}

// target is the entry's name, one for each app and config folder.
func wincredTarget(service, account string) string { return service + ":" + account }

func (k wincredKeyring) get(service, account string) ([]byte, error) {
	return k.store.read(wincredTarget(service, account))
}

func (k wincredKeyring) set(service, account string, secret []byte) error {
	if len(secret) > wincredMaxSecret {
		return fmt.Errorf("the sign-in is %d bytes and an entry there holds %d", len(secret), wincredMaxSecret)
	}
	return k.store.write(wincredTarget(service, account), secret)
}

func (k wincredKeyring) delete(service, account string) error {
	return k.store.remove(wincredTarget(service, account))
}
