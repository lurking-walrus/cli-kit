package clikit

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// A token from the environment variable Config.TokenEnv names. While it is set
// it is used instead of the saved sign-in, never together with it: a refused
// token is an error, not a reason to act as someone else. It is read again for
// each request's client and kept nowhere.

func (a *App) envToken() string {
	if a.cfg.TokenEnv == "" {
		return ""
	}
	return strings.TrimSpace(a.Getenv(a.cfg.TokenEnv))
}

// checkTokenURL allows the token to go only to the built-in server or the one
// the environment names, which whoever set the token controls. A --url in a
// command or the address of an earlier sign-in doesn't say where it is from.
func (a *App) checkTokenURL(s settings) error {
	fromEnv := a.Getenv(a.envName("URL"))
	if s.URL == a.normURL("") || (fromEnv != "" && s.URL == a.normURL(fromEnv)) {
		return nil
	}
	return usageErr("the token in %s is not sent to %s. If it is from there, set %s=%s; otherwise unset %s to use the saved sign-in",
		a.cfg.TokenEnv, s.URL, a.envName("URL"), s.URL, a.cfg.TokenEnv)
}

// tokenRefused is the error for a 401 on the environment's token.
func (a *App) tokenRefused(status int, body []byte) *cliError {
	ce := a.apiErrorFrom(status, body)
	ce.Message = "The token in " + a.cfg.TokenEnv + " was refused: it is wrong, expired or revoked. Set another, or unset " +
		a.cfg.TokenEnv + " to use the saved sign-in."
	if a.cfg.TokenHelp != "" {
		ce.Hint = a.cfg.TokenHelp
	}
	return ce
}

// refuseWithToken stops login and logout, which would not change what the next
// command uses.
func (a *App) refuseWithToken(command string) error {
	if a.envToken() == "" {
		return nil
	}
	return usageErr("%s is set, so every command uses its token. Nothing was changed: neither it nor the saved sign-in. To use `%s %s`, unset %s first",
		a.cfg.TokenEnv, a.cfg.Name, command, a.cfg.TokenEnv)
}

// http is the client to send with. The environment's token doesn't follow a
// redirect to another address; net/http would send it on to a subdomain or
// another port.
func (c *Client) http() *http.Client {
	if c.envToken == "" {
		return c.a.HTTP
	}
	h := *c.a.HTTP
	next := h.CheckRedirect
	h.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		base, err := url.Parse(c.base)
		if err != nil || req.URL.Scheme != base.Scheme || req.URL.Host != base.Host {
			return errors.New("it redirects to another address, where the token in " + c.a.cfg.TokenEnv + " is not sent")
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &h
}
