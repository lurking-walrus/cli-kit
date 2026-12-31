//go:build !linux && !windows

package clikit

// macOS uses App.Security; other systems have only the file.
func systemKeyring(func(string) string) keyring { return nil }
