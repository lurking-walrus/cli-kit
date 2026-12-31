package clikit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type updating struct {
	*App
	exe    string
	env    map[string]string
	starts int
	now    time.Time
	errOut *bytes.Buffer
}

// updatingApp is a released tool whose server has another build.
func updatingApp(t *testing.T, build string, change func(*Config)) *updating {
	t.Helper()
	sum := sha256.Sum256([]byte(build))
	name := binaryName("my-app", runtime.GOOS, runtime.GOARCH)
	mux := http.NewServeMux()
	mux.HandleFunc("/downloads/"+sumsFile, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	})
	mux.HandleFunc("/downloads/"+name, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, build) })
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	cfg := Config{Name: "my-app", Version: "1.0.0", DefaultURL: srv.URL}
	if change != nil {
		change(&cfg)
	}
	u := &updating{App: New(cfg), exe: filepath.Join(t.TempDir(), "my-app"), now: time.Unix(1_800_000_000, 0), errOut: &bytes.Buffer{}}
	u.env = map[string]string{"MY_APP_CONFIG_DIR": t.TempDir()}
	if err := os.WriteFile(u.exe, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	u.HTTP = srv.Client()
	u.Getenv = func(k string) string { return u.env[k] }
	u.Now = func() time.Time { return u.now }
	u.ExePath = func() (string, error) { return u.exe, nil }
	u.StartUpdate = func(string) error { u.starts++; return nil }
	u.TryBuild = func(string) error { return nil }
	u.Stdout, u.Stderr, u.StdoutTTY = &bytes.Buffer{}, u.errOut, false
	return u
}

func (u *updating) installed(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(u.exe)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAutoUpdateChecksOnceAnHour(t *testing.T) {
	u := updatingApp(t, "new build", nil)
	for _, step := range []struct {
		wait time.Duration
		want int
	}{{0, 1}, {time.Minute, 1}, {58 * time.Minute, 1}, {time.Minute, 2}, {-24 * time.Hour, 3}} {
		u.now = u.now.Add(step.wait)
		if u.AutoUpdate(); u.starts != step.want {
			t.Fatalf("after %s: %d checks, want %d", step.wait, u.starts, step.want)
		}
	}
}

func TestAutoUpdateInstallsAndSaysSoOnce(t *testing.T) {
	u := updatingApp(t, "new build", nil)
	if code := u.updateInBackground(); code != ExitOK || u.installed(t) != "new build" {
		t.Fatalf("exit %d, installed %q", code, u.installed(t))
	}
	u.cfg.Version, u.StdoutTTY = "1.1.0", true
	u.AutoUpdate()
	if got := u.errOut.String(); got != "my-app was updated to 1.1.0 (was 1.0.0).\n" {
		t.Fatalf("said %q", got)
	}
	u.errOut.Reset()
	if u.AutoUpdate(); u.errOut.Len() != 0 {
		t.Fatalf("said it again: %q", u.errOut)
	}
}

func TestAutoUpdateOff(t *testing.T) {
	for name, c := range map[string]struct {
		cfg func(*Config)
		set func(*updating)
	}{
		"development build":  {cfg: func(c *Config) { c.Version = "" }},
		"no built-in server": {cfg: func(c *Config) { c.DefaultURL = "" }},
		"plain http":         {cfg: func(c *Config) { c.DefaultURL = "http://localhost:3000" }},
		"manual":             {cfg: func(c *Config) { c.ManualUpdates = true }},
		"environment":        {set: func(u *updating) { u.env["MY_APP_NO_AUTO_UPDATE"] = "1" }},
		"CI":                 {set: func(u *updating) { u.env["CI"] = "true" }},
		"command": {set: func(u *updating) {
			if code := u.Run([]string{"update", "--auto", "off"}); code != ExitOK {
				t.Fatal(code)
			}
		}},
		"Homebrew": {set: func(u *updating) {
			dir := filepath.Join(filepath.Dir(u.exe), "Cellar", "my-app")
			if err := errors.Join(os.MkdirAll(dir, 0o755), os.Rename(u.exe, filepath.Join(dir, "my-app"))); err != nil {
				t.Fatal(err)
			}
			u.exe = filepath.Join(dir, "my-app")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			u := updatingApp(t, "new build", c.cfg)
			if c.set != nil {
				c.set(u)
			}
			if u.AutoUpdate(); u.starts != 0 {
				t.Error("started a check")
			}
			if u.updateInBackground(); u.installed(t) != "old build" {
				t.Error("installed a build")
			}
		})
	}
}

// Another server's build is installed only when a person asks for it.
func TestAutoUpdateUsesOnlyTheBuiltInServer(t *testing.T) {
	u, other := updatingApp(t, "new build", nil), updatingApp(t, "other build", nil)
	u.env["MY_APP_URL"] = other.cfg.DefaultURL
	if err := u.saveFile(fileConfig{URL: other.cfg.DefaultURL}); err != nil {
		t.Fatal(err)
	}
	if u.updateInBackground(); u.installed(t) != "new build" {
		t.Fatalf("installed %q", u.installed(t))
	}
}

func TestABuildThatDoesNotRunIsNotInstalled(t *testing.T) {
	u := updatingApp(t, "broken build", nil)
	u.TryBuild = func(path string) error {
		if b, _ := os.ReadFile(path); string(b) != "broken build" {
			t.Errorf("tried %q", b)
		}
		return errors.New("does not run")
	}
	if code := u.updateInBackground(); code == ExitOK || u.installed(t) != "old build" {
		t.Fatalf("exit %d, installed %q", code, u.installed(t))
	}
	left, _ := os.ReadDir(filepath.Dir(u.exe))
	if len(left) != 1 {
		t.Fatalf("left %v behind", left)
	}
	var detail string
	u.checkAutoUpdate(func(_, status, d, _ string) { detail = status + " " + d })
	if !strings.HasPrefix(detail, "warn") || !strings.Contains(detail, "does not run") {
		t.Fatalf("doctor says %q", detail)
	}
}

func TestUpdateRefusesARedirectToHTTP(t *testing.T) {
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	srv := httptest.NewTLSServer(http.RedirectHandler(plain.URL, http.StatusFound))
	defer srv.Close()
	a := New(Config{Name: "my-app"})
	a.HTTP = srv.Client()
	if _, err := a.download(srv.URL, 1); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatal(err)
	}
}
