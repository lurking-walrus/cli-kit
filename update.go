package clikit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// The web app serves the builds from /downloads/ (scripts/build-cli.sh).
const (
	downloadsPath = "/downloads/"
	sumsFile      = "SHA256SUMS.txt"
)

// binaryName must match cliBinaryName in src/lib/cli/identity.ts. Every name
// has an extension: CloudFront serves an extensionless path under a public/
// folder as a directory index.
func binaryName(cli, goos, goarch string) string {
	name := cli + "-" + goos + "-" + goarch
	if goos == "windows" {
		return name + ".exe"
	}
	return name + ".bin"
}

// parseSums reads `<sha256>  <file>` lines (sha256sum / shasum format).
func parseSums(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 || len(fields[0]) != 64 {
			continue
		}
		out[strings.TrimPrefix(fields[1], "*")] = strings.ToLower(fields[0])
	}
	return out
}

func (a *App) download(u string, limit int64) ([]byte, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", a.userAgent())
	hc := &http.Client{Timeout: 5 * time.Minute, Transport: a.HTTP.Transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= 10 || (req.URL.Scheme == "https" && next.URL.Scheme != "https") {
				return errors.New("refusing to follow a redirect to " + next.URL.Host)
			}
			return nil
		}}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading %s: %s", u, resp.Status)
	}
	return readLimited(resp.Body, limit)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// installedPath is this executable, not a link to it.
func (a *App) installedPath() (string, error) {
	exe, err := a.ExePath()
	if err != nil {
		return "", fmt.Errorf("finding this executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe, nil
}

func runUpdate(a *App, inv *invocation) error {
	if inv.has("auto") {
		return a.setAutoUpdate(inv, inv.flags["auto"])
	}
	s, err := a.settings(inv)
	if err != nil {
		return err
	}
	exe, err := a.installedPath()
	if err != nil {
		return err
	}
	updated, err := a.installBuild(s.URL, exe)
	if err != nil {
		return err
	}
	return a.reportUpdate(inv, updated, exe)
}

// installBuild replaces exe with server's current build, if it is another one.
// The server's build wins even if it is older, so that an app can take a bad
// build back.
func (a *App) installBuild(server, exe string) (updated bool, err error) {
	name := binaryName(a.cfg.Name, runtime.GOOS, runtime.GOARCH)
	base := server + downloadsPath
	sums, err := a.download(base+sumsFile, 1<<20)
	if err != nil {
		return false, err
	}
	want, ok := parseSums(sums)[name]
	if !ok {
		return false, fmt.Errorf("%s%s has no build for %s", base, sumsFile, name)
	}
	if fileSHA256(exe) == want {
		return false, nil
	}
	bin, err := a.download(base+name, 200<<20)
	if err != nil {
		return false, err
	}
	got := sha256.Sum256(bin)
	if hex.EncodeToString(got[:]) != want {
		return false, fmt.Errorf("checksum mismatch for %s: not installing it", name)
	}
	if err := a.replaceExecutable(exe, bin); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) reportUpdate(inv *invocation, updated bool, path string) error {
	if a.text(inv) {
		if updated {
			fmt.Fprintf(a.Stdout, "Updated %s (was %s).\n", path, a.cfg.Version)
		} else {
			fmt.Fprintf(a.Stdout, "%s is up to date.\n", path)
		}
		return nil
	}
	writeJSON(a.Stdout, map[string]any{"updated": updated, "path": path, "previousVersion": a.cfg.Version})
	return nil
}

// replaceExecutable swaps exe for the new bytes atomically. A running exe
// can't be overwritten on Windows but can be renamed, so it moves to
// exe.old-<time> (removed by cleanupOldBinary on the first run after it ends).
func (a *App) replaceExecutable(exe string, bin []byte) error {
	dir := filepath.Dir(exe)
	pattern := "." + a.cfg.Name + "-update-*"
	if runtime.GOOS == "windows" {
		pattern += ".exe" // or it can't be run
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return fmt.Errorf("can't write to %s (reinstall with the install script instead): %w", dir, err)
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(bin)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmpName)
		return fmt.Errorf("writing the new binary: %v %v", werr, cerr)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		os.Remove(tmpName)
		return err
	}
	if a.TryBuild != nil {
		if err := a.TryBuild(tmpName); err != nil {
			os.Remove(tmpName)
			return err
		}
	}
	if runtime.GOOS == "windows" {
		// A name of its own: an earlier one may still be running, as an MCP server
		// does for days.
		old := fmt.Sprintf("%s.old-%d", exe, a.Now().UnixNano())
		if err := os.Rename(exe, old); err != nil {
			os.Remove(tmpName)
			return fmt.Errorf("moving the running binary aside: %w", err)
		}
		if err := os.Rename(tmpName, exe); err != nil {
			_ = os.Rename(old, exe)
			os.Remove(tmpName)
			return fmt.Errorf("installing the new binary: %w", err)
		}
		return nil
	}
	if err := os.Rename(tmpName, exe); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("installing the new binary: %w", err)
	}
	return nil
}

// cleanupOldBinary removes what Windows updates leave behind. One that is still
// running can't be removed, and stays for a later run.
func (a *App) cleanupOldBinary() {
	if runtime.GOOS != "windows" {
		return
	}
	if exe, err := a.ExePath(); err == nil {
		files, _ := os.ReadDir(filepath.Dir(exe))
		for _, f := range files {
			if strings.HasPrefix(f.Name(), filepath.Base(exe)+".old") {
				_ = os.Remove(filepath.Join(filepath.Dir(exe), f.Name()))
			}
		}
	}
}
