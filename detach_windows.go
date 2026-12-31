package clikit

import (
	"os/exec"
	"syscall"
)

// detach keeps a separate process from showing a window or getting the
// terminal's Ctrl+C.
func detach(cmd *exec.Cmd) {
	const createNoWindow = 0x08000000
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow | syscall.CREATE_NEW_PROCESS_GROUP}
}
