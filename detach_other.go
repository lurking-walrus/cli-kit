//go:build !unix && !windows

package clikit

import "os/exec"

func detach(*exec.Cmd) {}
