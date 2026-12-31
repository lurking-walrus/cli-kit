package clikit

func systemKeyring(getenv func(string) string) keyring {
	return secretService{address: sessionBus(getenv), timeout: secretServiceTimeout}
}
