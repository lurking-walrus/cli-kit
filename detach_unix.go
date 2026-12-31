//go:build unix

package clikit

import (
	"os/exec"
	"syscall"
)

// detach lets a separate process outlive the terminal.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
