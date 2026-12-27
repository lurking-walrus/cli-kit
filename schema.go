package clikit

import "strings"

// inputSchema is the JSON Schema of an operation's arguments, used by both
// `schema` and the MCP tool list.
func (op Operation) inputSchema() map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, p := range op.Params {
		props[p.Name] = map[string]any{"type": "string", "description": p.Help}
		if p.Required {
			required = append(required, p.Name)
		}
	}
	if op.DryRun {
		props["dry_run"] = map[string]any{"type": "boolean", "description": "check what would happen and change nothing"}
	}
	return objectSchema(props, required)
}

// inputSchema is the same for a built-in command.
func (c *command) inputSchema() map[string]any {
	if c.op != nil {
		return c.op.inputSchema()
	}
	props := map[string]any{}
	required := []string{}
	for _, a := range c.Args {
		if a.Variadic {
			props[a.Name] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		} else {
			props[a.Name] = map[string]any{"type": "string"}
		}
		if !a.Optional {
			required = append(required, a.Name)
		}
	}
	for _, f := range c.Flags {
		typ := "string"
		if f.Bool {
			typ = "boolean"
		}
		props[f.Name] = map[string]any{"type": typ, "description": f.Help}
	}
	return objectSchema(props, required)
}

func objectSchema(props map[string]any, required []string) map[string]any {
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

// runSchema prints JSON whatever the output format: a schema is for programs.
func runSchema(a *App, inv *invocation) error {
	words := strings.Fields(strings.Join(inv.pos, " "))
	c, n := a.findCommand(words)
	if c == nil || n != len(words) {
		return usageErr("no such command: %s", strings.Join(words, " "))
	}
	var output map[string]any
	readOnly := false
	if c.op != nil {
		output, readOnly = c.op.Output, c.op.ReadOnly
	}
	writeJSON(a.Stdout, map[string]any{
		"command": c.name, "summary": c.Summary, "usage": c.usage(a.cfg.Name),
		"readOnly": readOnly, "destructive": c.destructive, "dryRun": c.dryRun,
		"input": c.inputSchema(), "output": output,
	})
	return nil
}
