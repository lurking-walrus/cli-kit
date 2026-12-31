package clikit

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	advapi32    = syscall.NewLazyDLL("advapi32.dll")
	credReadW   = advapi32.NewProc("CredReadW")
	credWriteW  = advapi32.NewProc("CredWriteW")
	credDeleteW = advapi32.NewProc("CredDeleteW")
	credFree    = advapi32.NewProc("CredFree")
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2 // stays on this computer; does not roam

	errorNotFound           = syscall.Errno(1168)
	errorNoSuchLogonSession = syscall.Errno(1312)
)

// credentialW is CREDENTIALW.
type credentialW struct {
	flags              uint32
	typ                uint32
	targetName         *uint16
	comment            *uint16
	lastWritten        syscall.Filetime
	credentialBlobSize uint32
	credentialBlob     *byte
	persist            uint32
	attributeCount     uint32
	attributes         uintptr
	targetAlias        *uint16
	userName           *uint16
}

type windowsCredentials struct{}

func systemKeyring(func(string) string) keyring { return wincredKeyring{windowsCredentials{}} }

// credTarget converts the name, and checks the call can be made at all: Call
// panics when it can't.
func credTarget(target string, proc *syscall.LazyProc) (*uint16, error) {
	if err := proc.Find(); err != nil {
		return nil, fmt.Errorf("%w: %v", errNoKeyring, err)
	}
	return syscall.UTF16PtrFromString(target)
}

func credError(err error) error {
	if errors.Is(err, errorNoSuchLogonSession) {
		return fmt.Errorf("%w: this Windows session has no Credential Manager", errNoKeyring)
	}
	return err
}

func (windowsCredentials) read(target string) ([]byte, error) {
	name, err := credTarget(target, credReadW)
	if err != nil {
		return nil, err
	}
	var cred *credentialW
	ok, _, err := credReadW.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred)))
	if ok == 0 {
		if errors.Is(err, errorNotFound) {
			return nil, errNotInKeychain
		}
		return nil, credError(err)
	}
	defer credFree.Call(uintptr(unsafe.Pointer(cred)))
	return bytes.Clone(unsafe.Slice(cred.credentialBlob, cred.credentialBlobSize)), nil
}

func (windowsCredentials) write(target string, secret []byte) error {
	name, err := credTarget(target, credWriteW)
	if err != nil {
		return err
	}
	if len(secret) == 0 {
		return errors.New("there is nothing to keep")
	}
	cred := credentialW{
		typ:                credTypeGeneric,
		targetName:         name,
		credentialBlobSize: uint32(len(secret)),
		credentialBlob:     &secret[0],
		persist:            credPersistLocalMachine,
	}
	ok, _, err := credWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	runtime.KeepAlive(&cred)
	if ok == 0 {
		return credError(err)
	}
	return nil
}

func (windowsCredentials) remove(target string) error {
	name, err := credTarget(target, credDeleteW)
	if err != nil {
		return err
	}
	ok, _, err := credDeleteW.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0)
	if ok == 0 && !errors.Is(err, errorNotFound) {
		return credError(err)
	}
	return nil
}
