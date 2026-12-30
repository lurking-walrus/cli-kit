//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package clikit

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// Long enough for another process's refresh and Keychain prompt.
const lockWait = 90 * time.Second

// lockFile takes an exclusive lock that the system drops if the process dies.
// If it can't be had, the caller carries on without it, as it did before there
// was a lock.
func lockFile(path string) (unlock func()) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}
	}
	for end := time.Now().Add(lockWait); ; time.Sleep(20 * time.Millisecond) {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(end) {
			break
		}
	}
	return func() { _ = f.Close() } // closing releases it
}
