package clikit

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Browser sign-in: OAuth 2.0 authorization code with PKCE (RFC 7636) and a
// loopback redirect (RFC 8252), falling back to a short code typed by the
// person when this machine can't show a browser (README.md, "Server contract").

const oobRedirect = "urn:ietf:wg:oauth:2.0:oob"

func randomURLString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// newVerifier returns a PKCE code_verifier: 32 random bytes, base64url (43 chars).
func newVerifier() string { return randomURLString(32) }

// pkceChallenge is the S256 code_challenge for a verifier.
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (a *App) authorizeURL(base, redirect, challenge, state, device, scope string) string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {a.clientID()},
		"redirect_uri":          {redirect},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"device":                {device},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	return base + "/cli-auth?" + q.Encode()
}

// defaultDevice is "<first name>'s <hostname>", e.g. "Ada's MacBook-Pro".
func (a *App) defaultDevice() string {
	name := ""
	if u, err := user.Current(); err == nil {
		if f := strings.Fields(u.Name); len(f) > 0 {
			name = f[0]
		} else {
			name = u.Username
			if i := strings.LastIndexAny(name, `\/`); i >= 0 {
				name = name[i+1:]
			}
		}
	}
	if name == "" {
		name = firstNonEmpty(os.Getenv("USER"), os.Getenv("USERNAME"), a.cfg.Name)
	}
	host, _ := os.Hostname()
	host = strings.TrimSuffix(strings.TrimSuffix(host, ".local"), ".lan")
	if host == "" {
		return name + "'s computer"
	}
	return name + "'s " + host
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// --- the loopback listener ---

const pageStyle = `<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#1a1a1a;background:#fff}@media(prefers-color-scheme:dark){body{color:#eee;background:#161616}}h1{font-size:1.4rem}</style>`

func writePage(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width"><title>%s</title>%s</head><body><h1>%s</h1><p>%s</p></body></html>`,
		html.EscapeString(title), pageStyle, html.EscapeString(title), html.EscapeString(msg))
}

type callbackResult struct {
	code string
	err  error
}

// errUseCode means "no browser after all; sign in with a typed code".
var errUseCode = errors.New("use a typed code")

// loopbackFlow listens on 127.0.0.1, opens the browser and waits for the
// approval page to redirect back with a code.
func (a *App) loopbackFlow(base, challenge, state, device, scope string) (code, redirect string, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", errUseCode
	}
	redirect = fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	results := make(chan callbackResult, 1)
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			writePage(w, http.StatusBadRequest, "Sign-in failed",
				"This sign-in doesn't match the one your terminal started. Run "+a.cfg.Name+" login again.")
			return
		}
		handled := false
		once.Do(func() {
			handled = true
			if e := q.Get("error"); e != "" {
				writePage(w, http.StatusOK, "Not signed in", "Sign-in was cancelled. You can close this tab.")
				results <- callbackResult{err: &cliError{Message: "sign-in was not approved in the browser", code: ExitAuth}}
				return
			}
			c := q.Get("code")
			if c == "" {
				writePage(w, http.StatusBadRequest, "Sign-in failed", "No code came back. Run "+a.cfg.Name+" login again.")
				results <- callbackResult{err: &cliError{Message: "the browser returned no code", code: ExitAuth}}
				return
			}
			writePage(w, http.StatusOK, "Signed in", "You can close this tab and return to your terminal.")
			results <- callbackResult{code: c}
		})
		if !handled {
			writePage(w, http.StatusOK, "Already handled", "You can close this tab.")
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	u := a.authorizeURL(base, redirect, challenge, state, device, scope)
	if a.OnAuthorizeURL != nil {
		a.OnAuthorizeURL(u)
	}
	if err := a.OpenBrowser(u); err != nil {
		if a.StdinTTY {
			fmt.Fprintln(a.Stderr, "Couldn't open a browser; signing in with a code instead.")
			return "", "", errUseCode
		}
		// Nobody can type a code either (an agent ran this): keep waiting, in
		// case a person opens the link.
	} else {
		fmt.Fprintf(a.Stderr, "Opening your browser to sign in to %s...\n", a.cfg.Title)
	}
	fmt.Fprintf(a.Stderr, "If it didn't open, visit:\n\n  %s\n\nWaiting for you to approve (Ctrl-C to cancel)...\n", u)
	select {
	case r := <-results:
		return r.code, redirect, r.err
	case <-time.After(a.LoginTimeout):
		return "", "", &cliError{Message: "timed out waiting for the browser; run " + a.cfg.Name + " login again", code: ExitAuth}
	}
}

// codeFlow shows a link to open on any device and reads the short code the
// approval page shows.
func (a *App) codeFlow(base, challenge, state, device, scope string) (string, error) {
	u := a.authorizeURL(base, oobRedirect, challenge, state, device, scope)
	if a.OnAuthorizeURL != nil {
		a.OnAuthorizeURL(u)
	}
	fmt.Fprintf(a.Stderr, "Open this link in a browser on any device, sign in and approve:\n\n  %s\n\nThen type the code it shows: ", u)
	// The code is only good for as long as the sign-in request, so the wait ends with
	// it: a pipe that stays open and silent must not hold an agent forever. The read
	// itself can't be cancelled; it ends with the process.
	var line string
	var err error
	read := make(chan struct{})
	go func() {
		defer close(read)
		line, err = bufio.NewReader(io.LimitReader(a.Stdin, 4<<10)).ReadString('\n')
	}()
	select {
	case <-read:
	case <-time.After(a.LoginTimeout):
		fmt.Fprintln(a.Stderr)
		return "", &cliError{Message: "timed out waiting for the code; run " + a.cfg.Name + " login again", code: ExitAuth}
	}
	if !a.StdinTTY {
		fmt.Fprintln(a.Stderr)
	}
	if err != nil && err != io.EOF {
		return "", &cliError{Message: "reading the code: " + err.Error(), code: ExitError}
	}
	code := strings.TrimSpace(line)
	if code == "" {
		return "", &cliError{Message: "no code entered; run " + a.cfg.Name + " login again", code: ExitAuth}
	}
	return code, nil
}

// keptSignIn adds, to a `login` that changed nothing, that the sign-in there
// was still works.
func (a *App) keptSignIn(err error, had bool) error {
	if !a.hasScopes() || !had {
		return err
	}
	ce := toCLIError(err, a.secrets)
	ce.Hint = "Nothing was changed: your earlier sign-in is unchanged."
	return ce
}

func runLogin(a *App, inv *invocation) error {
	if err := a.refuseWithToken("login"); err != nil {
		return err
	}
	s, err := a.settings(inv)
	if err != nil {
		return err
	}
	scope, err := a.requestedScope(inv)
	if err != nil {
		return err
	}
	had := s.Creds != nil
	device := strings.TrimSpace(inv.flags["device"])
	if device == "" {
		device = a.defaultDevice()
	}
	verifier, state := newVerifier(), randomURLString(24)
	a.addSecret(verifier)
	challenge := pkceChallenge(verifier)

	useCode := inv.flags["no-browser"] == "true"
	if !useCode && !a.CanOpen() {
		fmt.Fprintln(a.Stderr, "No browser on this machine; signing in with a code instead.")
		useCode = true
	}
	if scope != "" {
		fmt.Fprintf(a.Stderr, "Asking for the %s permission. Approve it in the browser only if you want that.\n", a.describe(scope))
	}
	var code, redirect string
	if !useCode {
		code, redirect, err = a.loopbackFlow(s.URL, challenge, state, device, scope)
		if errors.Is(err, errUseCode) {
			useCode = true
		} else if err != nil {
			return a.keptSignIn(err, had)
		}
	}
	if useCode {
		redirect = oobRedirect
		if code, err = a.codeFlow(s.URL, challenge, state, device, scope); err != nil {
			return a.keptSignIn(err, had)
		}
	}
	a.addSecret(code)

	tr, err := a.tokenGrant(s.URL, map[string]string{
		"grant_type": "authorization_code", "client_id": a.clientID(),
		"code": code, "code_verifier": verifier, "redirect_uri": redirect,
	}, inv.verbose)
	if err != nil {
		var oe *oauthError
		if errors.As(err, &oe) {
			return a.keptSignIn(&cliError{Message: "sign-in failed: " + oe.Description + " Run " + a.cfg.Name + " login again.", Status: oe.Status, code: ExitAuth}, had)
		}
		return a.keptSignIn(err, had)
	}
	unlock := a.lockSignIn()
	defer unlock()
	file, err := a.loadFile()
	if err != nil {
		file = fileConfig{}
	}
	file.clearCredentials()
	file.URL, file.Device = s.URL, device
	if s.URL == a.builtInURL() {
		file.URL = "" // follow the built-in URL if a later build changes it
	}
	a.applyTokens(&file, tr)
	if err := a.storeSignIn(&file); err != nil {
		return toCLIError(err, a.secrets)
	}
	a.tellWhereSignInIs(&file)
	unlock() // the check below may refresh, which takes it again

	c := &Client{a: a, base: s.URL, creds: &file}
	if inv.verbose {
		c.verbose = a.Stderr
	}
	out, err := c.Do("GET", "/me", nil)
	if err != nil {
		return err
	}
	var me struct {
		User map[string]any `json:"user"`
	}
	_ = json.Unmarshal(out, &me)
	granted := c.creds.Scope
	short := scope != "" && !includesScope(granted, scope)
	if short {
		if granted == "" {
			fmt.Fprintf(a.Stderr, "The server didn't say what it granted, so this sign-in may not have %q.\n", scope)
		} else {
			fmt.Fprintf(a.Stderr, "You asked for %q, but the server granted %q.\n", scope, granted)
		}
	}
	if a.text(inv) {
		fmt.Fprintf(a.Stdout, "Signed in to %s as %v <%v> on %s.\n", s.URL, me.User["name"], me.User["email"], device)
		if scope != "" {
			fmt.Fprintln(a.Stdout, a.permissionLine(granted))
		}
		return nil
	}
	result := map[string]any{"signedIn": true, "url": s.URL, "user": me.User, "device": device}
	if scope != "" {
		if granted != "" {
			result["scope"] = granted
		}
		if short {
			result["requestedScope"] = scope
		}
	}
	writeJSON(a.Stdout, result)
	return nil
}

func runLogout(a *App, inv *invocation) error {
	if err := a.refuseWithToken("logout"); err != nil {
		return err
	}
	s, err := a.settings(inv)
	if err != nil {
		return err
	}
	had := s.Creds != nil
	revoked := false
	if had {
		defer a.lockSignIn()()
		file, readErr := a.readSignIn()
		if readErr != nil {
			fmt.Fprintln(a.Stderr, "Couldn't read the saved tokens, so the server wasn't told. Sign this device out in Settings → Command line.")
		}
		if file.RefreshToken != "" {
			status, _, err := a.postOAuth(s.URL, "revoke",
				map[string]string{"client_id": a.clientID(), "token": file.RefreshToken}, inv.verbose)
			revoked = err == nil && status == http.StatusOK
			if !revoked {
				fmt.Fprintln(a.Stderr, "Couldn't reach the server to sign this device out there; removed it here. Sign it out in Settings → Command line.")
			}
		}
		// The keyring first: if its item stays, so does the file's note of it,
		// and logout can be run again.
		if a.keyring() != nil {
			if err := a.keychainDelete(); err != nil && file.Keychain != "" {
				return &cliError{Message: fmt.Sprintf("Couldn't remove the sign-in from %s: %v. %s and run `%s logout` again.", a.keyringLabel(), err, a.keyringRemedy(), a.cfg.Name), code: ExitError}
			}
		} else if file.Keychain != "" {
			fmt.Fprintf(a.Stderr, "This run can't use the Keychain. Remove the %q item there by hand.\n", a.keychainService())
		}
		file.clearCredentials()
		file.Keychain = ""
		if file.URL == "" {
			err = a.removeFile()
		} else {
			err = a.saveFile(file)
		}
		if err != nil {
			return err
		}
	}
	if a.text(inv) {
		if had {
			fmt.Fprintln(a.Stdout, "Signed out.")
		} else {
			fmt.Fprintln(a.Stdout, "Not signed in.")
		}
		return nil
	}
	writeJSON(a.Stdout, map[string]any{"signedOut": true, "wasSignedIn": had, "revoked": revoked})
	return nil
}

// whoami checks the sign-in in use against the server.
func runWhoami(a *App, inv *invocation) error {
	c, s, err := a.client(inv)
	if err != nil {
		return err
	}
	if c.envToken == "" && s.Creds == nil {
		return a.notSignedIn()
	}
	out, err := c.Do("GET", "/me", nil)
	if err != nil {
		return err
	}
	var me struct {
		User map[string]any `json:"user"`
	}
	_ = json.Unmarshal(out, &me)
	if c.envToken != "" {
		if a.text(inv) {
			fmt.Fprintf(a.Stdout, "Using the token in %s on %s, as %v <%v>. The saved sign-in is not used.\n", a.cfg.TokenEnv, s.URL, me.User["name"], me.User["email"])
			return nil
		}
		writeJSON(a.Stdout, map[string]any{"url": s.URL, "urlSource": s.URLSource, "signInSource": "env", "tokenEnv": a.cfg.TokenEnv, "user": me.User})
		return nil
	}
	source, kept := "file", "a file only you can read"
	if c.creds.inKeychain {
		source, kept = "keychain", a.keyringLabel()
	}
	if a.text(inv) {
		fmt.Fprintf(a.Stdout, "Signed in to %s as %v <%v> on %s. The sign-in is kept in %s.\n", s.URL, me.User["name"], me.User["email"], c.creds.Device, kept)
		if a.hasScopes() {
			fmt.Fprintln(a.Stdout, a.permissionLine(c.creds.Scope))
		}
		return nil
	}
	result := map[string]any{"url": s.URL, "urlSource": s.URLSource, "signInSource": source, "device": c.creds.Device, "user": me.User}
	if a.hasScopes() && c.creds.Scope != "" {
		result["scope"] = c.creds.Scope
	}
	writeJSON(a.Stdout, result)
	return nil
}

// --- the browser ---

// canOpenBrowser: not over SSH (the browser would open on the remote
// machine's screen, or nowhere), and on Linux only with a display.
func (a *App) canOpenBrowser() bool {
	if a.Getenv("BROWSER") != "" {
		return true
	}
	if a.Getenv("SSH_CONNECTION") != "" || a.Getenv("SSH_TTY") != "" {
		return false
	}
	switch runtime.GOOS {
	case "darwin", "windows":
		return true
	}
	return a.Getenv("DISPLAY") != "" || a.Getenv("WAYLAND_DISPLAY") != ""
}

// openBrowserDefault honours $BROWSER (as git, gh and Python do), then the OS opener.
func (a *App) openBrowserDefault(u string) error {
	var cmd *exec.Cmd
	if b := a.Getenv("BROWSER"); b != "" {
		cmd = exec.Command(b, u)
	} else {
		switch runtime.GOOS {
		case "darwin":
			cmd = exec.Command("open", u)
		case "windows":
			cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
		default:
			cmd = exec.Command("xdg-open", u)
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		return nil // some openers stay running; assume it worked
	}
}
