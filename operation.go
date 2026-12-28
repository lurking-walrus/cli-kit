package clikit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Operation is one call to the app's /api/v1. Each becomes both a CLI command
// and an MCP tool, so an agent gets the same thing either way.
type Operation struct {
	Command     string // CLI path, e.g. "me set-name"
	Tool        string // MCP tool name, e.g. "me_set_name"
	Summary     string // one line, for help and the MCP tool title
	Description string // for the MCP tool; say when an agent should use it
	ReadOnly    bool
	// Destructive operations delete or overwrite. The command asks first, or
	// needs --yes when nobody can be asked.
	Destructive bool
	// Undo says, in a sentence, how a destructive operation can be undone,
	// e.g. "It can be restored for 30 days." The confirmation shows it instead
	// of "cannot be undone". Leave it empty when the operation is final.
	Undo string
	// DryRun allows --dry-run. Set it only once the server route honours the
	// "Dry-Run: true" request header and echoes it on the response.
	DryRun bool
	// Output is the response's JSON Schema, for `schema`; optional.
	Output map[string]any
	Params []Param
	// Call performs the request. in holds the parameters by name.
	Call func(c *Client, in map[string]any) ([]byte, error)
	// Text renders the response for a person; nil prints indented JSON.
	Text func(w io.Writer, body map[string]any)
}

// Param is one input of an Operation.
type Param struct {
	Name       string
	Help       string
	Required   bool
	Positional bool // a CLI argument rather than a --flag
}

// command turns the operation into a CLI command.
func (op Operation) command() *command {
	c := &command{name: op.Command, Summary: op.Summary, destructive: op.Destructive, dryRun: op.DryRun, op: &op}
	for _, p := range op.Params {
		if p.Positional {
			c.Args = append(c.Args, arg{Name: p.Name, Optional: !p.Required})
		} else {
			c.Flags = append(c.Flags, flag{Name: p.Name, Help: p.Help})
		}
	}
	c.run = func(a *App, inv *invocation) error {
		in := map[string]any{}
		i := 0
		for _, p := range op.Params {
			switch {
			case p.Positional && i < len(inv.pos):
				in[p.Name] = inv.pos[i]
				i++
			case !p.Positional && inv.has(p.Name):
				in[p.Name] = inv.flags[p.Name]
			case p.Required:
				return usageErr("usage: %s", c.usage(a.cfg.Name))
			}
		}
		cl, _, err := a.client(inv)
		if err != nil {
			return err
		}
		cl.dryRun = inv.dryRun
		if op.Destructive && !inv.dryRun && !inv.yes {
			if err := a.confirm(c); err != nil {
				return err
			}
		}
		out, err := op.Call(cl, in)
		if err != nil {
			return err
		}
		var body map[string]any
		if a.text(inv) && op.Text != nil && json.Unmarshal(out, &body) == nil {
			op.Text(a.Stdout, body)
			return nil
		}
		a.Stdout.Write(prettyJSON(out))
		return nil
	}
	return c
}

// confirm asks before a destructive command. Without a terminal there is nobody
// to ask, so it fails and names the flag.
func (a *App) confirm(c *command) error {
	if a.StdinTTY {
		warning := fmt.Sprintf("`%s %s` cannot be undone.", a.cfg.Name, c.name)
		if c.op != nil && strings.TrimSpace(c.op.Undo) != "" {
			warning = fmt.Sprintf("`%s %s`: %s", a.cfg.Name, c.name, strings.TrimSpace(c.op.Undo))
		}
		fmt.Fprintf(a.Stderr, "%s Continue? [y/N] ", warning)
		line, _ := bufio.NewReader(io.LimitReader(a.Stdin, 64)).ReadString('\n')
		if answer := strings.ToLower(strings.TrimSpace(line)); answer == "y" || answer == "yes" {
			return nil
		}
	}
	return usageErr("`%s %s` is destructive and was not confirmed: pass --yes", a.cfg.Name, c.name)
}
