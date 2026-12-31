package clikit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Exit codes of the command-line tool. Scripts and agents rely on them, so
// they are never renumbered.
const (
	ExitOK          = 0 // success
	ExitError       = 1 // anything else (server error, network, I/O)
	ExitUsage       = 2 // bad command, flag or argument
	ExitAuth        = 3 // not signed in, sign-in expired or revoked, or not approved
	ExitNotFound    = 4 // the server answered 404
	ExitValidation  = 5 // the server rejected the input (400, 422)
	ExitForbidden   = 6 // signed in, but not allowed (403)
	ExitConflict    = 7 // it changed or already exists (409, 412)
	ExitRateLimited = 8 // too many requests (429)
	ExitScope       = 9 // signed in, but without the permission level (403 insufficient_scope)
)

// cliError is every error the CLI reports. In JSON mode it is printed to
// stderr as {"error": "...", "status": 422, "issues": [...]}.
type cliError struct {
	Message string `json:"error"`
	// APICode is the server's stable code for the error, and Hint what a
	// person can do about it; both are empty unless the server sends them.
	APICode string `json:"code,omitempty"`
	Hint    string `json:"hint,omitempty"`
	Status  int    `json:"status,omitempty"`
	Issues  []any  `json:"issues,omitempty"`
	// RetryAfter is the seconds a rate-limited caller should wait.
	RetryAfter int `json:"retryAfter,omitempty"`
	code       int
}

func (e *cliError) Error() string { return e.Message }

func usageErr(format string, args ...any) *cliError {
	return &cliError{Message: fmt.Sprintf(format, args...), code: ExitUsage}
}

// UsageErrorf is an error for bad input, reported with ExitUsage. An
// Operation's Call returns it to reject a value before sending it.
func UsageErrorf(format string, args ...any) error { return usageErr(format, args...) }

func (a *App) notSignedIn() *cliError {
	return &cliError{Message: "Not signed in. Run: " + a.cfg.Name + " login", code: ExitAuth}
}

func exitCodeForStatus(status int) int {
	switch status {
	case http.StatusUnauthorized:
		return ExitAuth
	case http.StatusForbidden:
		return ExitForbidden
	case http.StatusConflict, http.StatusPreconditionFailed:
		return ExitConflict
	case http.StatusTooManyRequests:
		return ExitRateLimited
	case http.StatusNotFound:
		return ExitNotFound
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return ExitValidation
	}
	return ExitError
}

func exitCode(err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		if ce.code != 0 {
			return ce.code
		}
		if ce.Status != 0 {
			return exitCodeForStatus(ce.Status)
		}
	}
	return ExitError
}

// exitStatus ends a command with an exit code and no error message, when the
// command has already printed its result.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// toCLIError converts any error to a *cliError with every secret redacted.
func toCLIError(err error, secrets []string) *cliError {
	var ce *cliError
	if !errors.As(err, &ce) {
		ce = &cliError{Message: err.Error(), code: ExitError}
	}
	out := *ce
	out.Message = redact(out.Message, secrets)
	out.Hint = redact(out.Hint, secrets)
	out.APICode = redact(out.APICode, secrets)
	out.Issues, _ = redactAll(ce.Issues, secrets).([]any)
	return &out
}

// redactAll redacts every text in a decoded JSON value, without changing v.
func redactAll(v any, secrets []string) any {
	switch v := v.(type) {
	case string:
		return redact(v, secrets)
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = redactAll(v[i], secrets)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k := range v {
			out[redact(k, secrets)] = redactAll(v[k], secrets)
		}
		return out
	}
	return v
}

func redact(s string, secrets []string) string {
	for _, sec := range secrets {
		if len(sec) >= 8 {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	return s
}

// codeTwoFactorRequired is a 403 that means sign-in is unfinished, not that the
// account lacks permission.
const codeTwoFactorRequired = "two_factor_required"

// apiErrorFrom builds a *cliError from a non-2xx /api/v1 response. The exit
// code follows the status, so a server code the kit doesn't know still works.
func (a *App) apiErrorFrom(status int, body []byte) *cliError {
	var parsed struct {
		Error  string `json:"error"`
		Code   string `json:"code"`
		Hint   string `json:"hint"`
		Issues []any  `json:"issues"`
	}
	valid := json.Unmarshal(body, &parsed) == nil
	ce := &cliError{Status: status, code: exitCodeForStatus(status)}
	if valid {
		ce.APICode, ce.Hint = parsed.Code, parsed.Hint
	}
	if status == http.StatusUnauthorized {
		ce.Message = a.notSignedIn().Message
		return ce
	}
	if ce.APICode == codeTwoFactorRequired {
		ce.code = ExitAuth
	}
	if valid && parsed.Error != "" {
		ce.Message, ce.Issues = parsed.Error, parsed.Issues
		return ce
	}
	ce.Message = fmt.Sprintf("%d %s", status, http.StatusText(status))
	snippet := redact(strings.TrimSpace(string(body)), a.secrets) // before it is cut
	if len(snippet) > 200 {
		snippet = snippet[:200] + "..."
	}
	if snippet != "" && !strings.HasPrefix(snippet, "<") {
		ce.Message += ": " + snippet
	}
	return ce
}
