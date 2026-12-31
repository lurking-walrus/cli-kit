package clikit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// A tool keeps itself current while it is used: a command starts a separate
// process that compares this binary with the server's build and replaces it, so
// the command itself never waits and the next one runs the new build.
const (
	autoUpdateEvery = time.Hour
	// autoUpdateLimit bounds the separate process.
	autoUpdateLimit = 10 * time.Minute
	// backgroundArg is the whole command line of that process. Not a command:
	// people use `update`.
	backgroundArg = "__update"
)

// updateState is update.json, beside config.json. It holds no secrets.
type updateState struct {
	Off       bool      `json:"off,omitempty"` // `update --auto off`
	CheckedAt time.Time `json:"checked_at"`
	// From is the version an update replaced, until a person has been told.
	From  string `json:"from,omitempty"`
	Error string `json:"error,omitempty"` // why the last check failed
}

func (a *App) updateStatePath() (string, error) {
	p, err := a.configPath()
	return filepath.Join(filepath.Dir(p), "update.json"), err
}

func (a *App) loadUpdateState() updateState {
	var s updateState
	if p, err := a.updateStatePath(); err == nil {
		if b, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(b, &s) // unreadable: start again
		}
	}
	return s
}

func (a *App) saveUpdateState(s updateState) error {
	p, err := a.updateStatePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".update-*.json")
	if err != nil {
		return err
	}
	err = errors.Join(json.NewEncoder(f).Encode(s), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// autoUpdateOff says why this tool does not update itself, or "".
func (a *App) autoUpdateOff(state updateState) string {
	exe, err := a.installedPath()
	path := filepath.ToSlash(strings.ToLower(exe))
	switch {
	// Only over https and only from the address built in: --url, <NAME>_URL and
	// the saved server must not decide what gets installed unasked.
	case a.cfg.Version == "dev" || !strings.HasPrefix(a.cfg.DefaultURL, "https://"):
		return "this is a development build"
	case a.cfg.ManualUpdates:
		return "this tool updates only when asked"
	case state.Off:
		return "turned off with `" + a.cfg.Name + " update --auto off`"
	case a.Getenv(a.envName("NO_AUTO_UPDATE")) != "":
		return a.envName("NO_AUTO_UPDATE") + " is set"
	case a.Getenv("CI") != "":
		return "CI is set"
	case err != nil:
		return err.Error()
	case strings.Contains(path, "/cellar/") || strings.Contains(path, "/scoop/apps/"):
		return "a package manager installed it"
	}
	return ""
}

// AutoUpdate starts a check for a newer build in a separate process, at most
// once an hour. Main calls it. An app that can run without Main, such as one
// with a screen of its own, calls it first in its main function: in the separate
// process it does the update and exits.
func (a *App) AutoUpdate() {
	if len(os.Args) == 2 && os.Args[1] == backgroundArg {
		// Never left behind, whatever the network does.
		time.AfterFunc(autoUpdateLimit, func() { os.Exit(ExitError) })
		os.Exit(a.updateInBackground())
	}
	a.cleanupOldBinary()
	if len(os.Args) > 1 && os.Args[1] == "update" {
		return // about to be done, or changed, by the person
	}
	state := a.loadUpdateState()
	if state.From != "" && state.From != a.cfg.Version && a.StdoutTTY {
		fmt.Fprintf(a.Stderr, "%s was updated to %s (was %s).\n", a.cfg.Name, a.cfg.Version, state.From)
		state.From = ""
		_ = a.saveUpdateState(state)
	}
	since := a.Now().Sub(state.CheckedAt)
	if a.autoUpdateOff(state) != "" || (since >= 0 && since < autoUpdateEvery) {
		return
	}
	// Saved first, so that commands run at once start one check, and so that a
	// folder that can't be written doesn't start one every time.
	state.CheckedAt = a.Now()
	if a.saveUpdateState(state) != nil {
		return
	}
	if exe, err := a.installedPath(); err == nil {
		_ = a.StartUpdate(exe)
	}
}

// updateInBackground is that separate process. Nobody reads its output, so
// `doctor` reports what went wrong.
func (a *App) updateInBackground() int {
	if a.autoUpdateOff(a.loadUpdateState()) != "" {
		return ExitOK
	}
	exe, err := a.installedPath()
	updated := false
	if err == nil {
		updated, err = a.installBuild(a.builtInURL(), exe)
	}
	state := a.loadUpdateState() // may have changed during the download
	state.Error = ""
	if err != nil {
		state.Error = err.Error()
	}
	if updated {
		state.From = a.cfg.Version
	}
	if saveErr := a.saveUpdateState(state); err != nil || saveErr != nil {
		return ExitError
	}
	return ExitOK
}

func startUpdate(exe string) error {
	cmd := exec.Command(exe, backgroundArg)
	cmd.Dir = filepath.Dir(exe) // don't hold the person's folder open
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// tryBuild runs a downloaded build once, so that one that can't start on this
// machine is never installed.
func (a *App) tryBuild(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Env = append(os.Environ(), a.envName("NO_AUTO_UPDATE")+"=1")
	detach(cmd)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the new build does not run on this machine: %w", err)
	}
	return nil
}

func (a *App) setAutoUpdate(inv *invocation, value string) error {
	if value != "on" && value != "off" {
		return usageErr("--auto takes on or off")
	}
	state := a.loadUpdateState()
	state.Off = value == "off"
	if err := a.saveUpdateState(state); err != nil {
		return err
	}
	off := a.autoUpdateOff(state)
	if !a.text(inv) {
		out := map[string]any{"autoUpdate": off == ""}
		if off != "" {
			out["reason"] = off
		}
		writeJSON(a.Stdout, out)
	} else if off != "" {
		fmt.Fprintf(a.Stdout, "%s does not update itself: %s.\n", a.cfg.Name, off)
	} else {
		fmt.Fprintf(a.Stdout, "%s keeps itself up to date.\n", a.cfg.Name)
	}
	return nil
}

func (a *App) checkAutoUpdate(add addCheck) {
	state := a.loadUpdateState()
	switch off := a.autoUpdateOff(state); {
	case off != "":
		add("updates", "ok", "not automatic: "+off, "")
	case state.Error != "":
		add("updates", "warn", "the last automatic update failed: "+state.Error, "run `"+a.cfg.Name+" update`")
	default:
		add("updates", "ok", "automatic", "")
	}
}
