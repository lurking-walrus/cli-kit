package clikit

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// maxClockSkew is how far this machine's clock may be from the server's.
const maxClockSkew = 5 * time.Minute

// check is one line of `doctor`.
type check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "warn" or "fail"
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// runDoctor reports on everything that commonly breaks, and how to fix it. It
// exits 1 if any check fails; a warning does not.
func runDoctor(a *App, inv *invocation) error {
	var checks []check
	add := func(name, status, detail, fix string) {
		checks = append(checks, check{name, status, redact(detail, a.secrets), fix})
	}
	run := func(cmd string) string { return "run `" + a.cfg.Name + " " + cmd + "`" }

	file, err := a.loadFile()
	path, pathErr := a.configPath()
	switch {
	case pathErr != nil:
		add("config", "fail", pathErr.Error(), "set "+a.envName("CONFIG_DIR"))
	case err != nil:
		add("config", "fail", err.Error(), "delete "+path+" and "+run("login"))
	default:
		add("config", "ok", path, "")
	}
	s := a.resolveSettings(inv.url, file)
	// Opened before the storage is reported, since opening may move the tokens.
	var signInErr error
	if s.Creds != nil && a.envToken() == "" {
		var opened fileConfig
		if opened, signInErr = a.openSignIn(); signInErr == nil {
			file = opened
			s = a.resolveSettings(inv.url, file)
		}
	}
	if pathErr == nil {
		a.checkStorage(path, file, add)
	}
	a.checkAutoUpdate(add)
	if err := checkBaseURL(s.URL); err != nil {
		add("server", "fail", err.Error(), "check --url and "+a.envName("URL"))
	} else {
		a.checkServer(s.URL, add)
		a.checkSignIn(inv, s, signInErr, add)
	}

	failed := false
	for _, c := range checks {
		failed = failed || c.Status == "fail"
	}
	if a.text(inv) {
		for _, c := range checks {
			fmt.Fprintf(a.Stdout, "%-4s %-12s %s\n", c.Status, c.Name, c.Detail)
			if c.Fix != "" {
				fmt.Fprintf(a.Stdout, "     fix: %s\n", c.Fix)
			}
		}
	} else {
		writeJSON(a.Stdout, map[string]any{"ok": !failed, "checks": checks})
	}
	if failed {
		return exitStatus(ExitError)
	}
	return nil
}

type addCheck func(name, status, detail, fix string)

// checkStorage looks at the saved credentials file without creating anything
// outside its own folder.
func (a *App) checkStorage(path string, file fileConfig, add addCheck) {
	info, err := os.Stat(path)
	switch {
	case err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		add("credentials", "fail", fmt.Sprintf("other users can read %s (mode %04o)", path, info.Mode().Perm()), "chmod 600 "+path)
		return
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		add("credentials", "fail", err.Error(), "check the permissions of "+path)
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".doctor-*")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		add("credentials", "ok", "the config folder is created at sign-in", "")
		return
	case err != nil:
		add("credentials", "fail", err.Error(), "make "+filepath.Dir(path)+" writable")
	default:
		f.Close()
		_ = os.Remove(f.Name())
		a.reportStorage(file, add)
	}
}

// reportStorage says where the tokens are, and why not in the keyring.
func (a *App) reportStorage(file fileConfig, add addCheck) {
	const inFile = "saved in a file only you can read"
	reason := a.noKeychainReason()
	switch {
	case file.Keychain != "" && (file.inKeychain || !file.hasTokens()):
		add("credentials", "ok", "saved in "+a.keyringLabel(), "")
	case a.keyring() == nil && runtime.GOOS != "darwin":
		add("credentials", "ok", inFile, "")
	case reason != "":
		add("credentials", "ok", inFile+", not in "+a.keyringLabel()+": "+reason, "")
	case errors.Is(a.keychainErr, errNoKeyring):
		add("credentials", "ok", inFile+": "+a.keychainErr.Error(), "")
	case a.keychainErr != nil:
		add("credentials", "warn", inFile+": "+a.keyringLabel()+" can't be used: "+a.keychainErr.Error(), a.keyringRemedy())
	default:
		add("credentials", "ok", inFile, "")
	}
}

// checkServer reaches the server once, and uses the answer to compare the
// clock and the published build.
func (a *App) checkServer(base string, add addCheck) {
	url := base + downloadsPath + sumsFile
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		add("server", "fail", err.Error(), "")
		return
	}
	req.Header.Set("User-Agent", a.userAgent())
	resp, err := a.HTTP.Do(req)
	if err != nil {
		add("server", "fail", fmt.Sprintf("can't reach %s: %v", base, err), "check your network, or --url")
		return
	}
	defer resp.Body.Close()
	add("server", "ok", "reached "+base, "")

	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		if skew := a.Now().Sub(date); skew > maxClockSkew || skew < -maxClockSkew {
			add("clock", "fail", fmt.Sprintf("this machine's clock is %s off the server's", skew.Round(time.Second)), "turn on automatic time")
		} else {
			add("clock", "ok", "matches the server", "")
		}
	} else {
		add("clock", "warn", "the server sent no date to compare with", "")
	}
	a.checkVersion(resp, add)
}

func (a *App) checkVersion(sums *http.Response, add addCheck) {
	detail := a.cfg.Version + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
	if a.cfg.Version == "dev" {
		add("version", "ok", "development build", "")
		return
	}
	exe, err := a.ExePath()
	data, readErr := readLimited(sums.Body, 1<<20)
	want, ok := parseSums(data)[binaryName(a.cfg.Name, runtime.GOOS, runtime.GOARCH)]
	switch {
	case sums.StatusCode != http.StatusOK || readErr != nil || !ok:
		add("version", "warn", detail+": the server publishes no build to compare with", "")
	case err != nil:
		add("version", "warn", detail+": "+err.Error(), "")
	case fileSHA256(exe) != want:
		add("version", "warn", detail+": the server has a different build", "run `"+a.cfg.Name+" update`")
	default:
		add("version", "ok", detail+": the server's current build", "")
	}
}

func (a *App) checkSignIn(inv *invocation, s settings, signInErr error, add addCheck) {
	fix, detail := "run `"+a.cfg.Name+" login`", "signed in to "+s.URL
	token := a.envToken()
	if token != "" {
		if err := a.checkTokenURL(s); err != nil {
			add("sign-in", "fail", err.Error(), "")
			return
		}
		fix, detail = "set another token in "+a.cfg.TokenEnv+", or unset it", "using the token in "+a.cfg.TokenEnv+" on "+s.URL
	} else if s.Creds == nil {
		add("sign-in", "fail", "not signed in to "+s.URL, fix)
		return
	} else if signInErr != nil {
		add("sign-in", "fail", signInErr.Error(), fix)
		return
	}
	c := &Client{a: a, base: s.URL, creds: s.Creds, envToken: token}
	if inv.verbose {
		c.verbose = a.Stderr
	}
	if _, err := c.Do("GET", "/me", nil); err != nil {
		if exitCode(err) != ExitAuth {
			fix = ""
		}
		add("sign-in", "fail", err.Error(), fix)
		return
	}
	add("sign-in", "ok", detail, "")
}
