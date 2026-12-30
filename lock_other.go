//go:build !(darwin || linux || freebsd || netbsd || openbsd || dragonfly)

package clikit

// No Keychain here, so the sign-in is one file written atomically, and a
// refresh that loses a race reads it again.
func lockFile(string) (unlock func()) { return func() {} }
