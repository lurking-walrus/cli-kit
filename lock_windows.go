package clikit

import (
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"
)

var lockFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")

// Long enough for another process's refresh.
const lockWait = 90 * time.Second

// lockFile takes an exclusive lock that the system drops if the process dies.
// If it can't be had, the caller carries on without it.
func lockFile(path string) (unlock func()) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}
	}
	const exclusive, failImmediately = 2, 1
	const lockViolation = syscall.Errno(33)
	for end := time.Now().Add(lockWait); lockFileEx.Find() == nil; time.Sleep(20 * time.Millisecond) {
		var at syscall.Overlapped
		ok, _, err := lockFileEx.Call(f.Fd(), exclusive|failImmediately, 0, 1, 0, uintptr(unsafe.Pointer(&at)))
		if ok != 0 || !errors.Is(err, lockViolation) || time.Now().After(end) {
			break
		}
	}
	return func() { _ = f.Close() } // closing releases it
}
