package clikit

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var shellWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

var shells = []string{"bash", "zsh", "fish", "powershell"}

// completionTable maps a command path ("" is the root) to the words that can
// follow it. Anything that isn't a plain word is left out, so nothing from a
// command table can become shell code.
func (a *App) completionTable() (table map[string][]string, valueFlags []string) {
	table = map[string][]string{}
	add := func(path, word string) {
		if !slices.Contains(table[path], word) {
			table[path] = append(table[path], word)
		}
	}
	valueFlags = []string{"--url"}
	global := []string{"--json", "--text", "--url", "--verbose", "--help"}
	for _, c := range a.commands {
		words := strings.Fields(c.name)
		if slices.ContainsFunc(words, func(w string) bool { return !shellWord.MatchString(w) }) {
			continue
		}
		for i, w := range words {
			path := strings.Join(words[:i], " ")
			add(path, w)
			// `help` and `schema` take a command, so they complete like the root.
			add(strings.TrimSpace("help "+path), w)
			add(strings.TrimSpace("schema "+path), w)
		}
		name := strings.Join(words, " ")
		for _, f := range c.Flags {
			if !shellWord.MatchString(f.Name) {
				continue
			}
			add(name, "--"+f.Name)
			if !f.Bool && !slices.Contains(valueFlags, "--"+f.Name) {
				valueFlags = append(valueFlags, "--"+f.Name)
			}
		}
		if c.destructive {
			add(name, "--yes")
		}
		if c.dryRun {
			add(name, "--dry-run")
		}
		if name == "completion" {
			for _, s := range shells {
				add(name, s)
			}
		}
		if _, ok := table[name]; !ok {
			table[name] = nil
		}
	}
	for path := range table {
		for _, g := range global {
			add(path, g)
		}
	}
	return table, valueFlags
}

// paths returns the table's keys, longest first, so a shell `case` matches the
// most specific one. The root ("") is left to the default branch.
func paths(table map[string][]string) []string {
	out := []string{}
	for p := range table {
		if p != "" {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(x, y string) int {
		if n := len(strings.Fields(y)) - len(strings.Fields(x)); n != 0 {
			return n
		}
		return strings.Compare(x, y)
	})
	return out
}

func runCompletion(a *App, inv *invocation) error {
	name := a.cfg.Name
	if !shellWord.MatchString(name) {
		return fmt.Errorf("completion needs a CLI name of letters, digits and hyphens, not %q", name)
	}
	table, valueFlags := a.completionTable()
	fn := strings.ReplaceAll(name, "-", "_")
	var b strings.Builder
	switch inv.pos[0] {
	case "bash":
		fmt.Fprintf(&b, "# bash completion for %[1]s. Load it with: source <(%[1]s completion bash)\n", name)
		fmt.Fprintf(&b, "_%s_complete() {\n\tlocal cur=\"${COMP_WORDS[COMP_CWORD]}\" cmd=\"\" words i w\n", fn)
		fmt.Fprintf(&b, "\tfor ((i = 1; i < COMP_CWORD; i++)); do\n\t\tw=\"${COMP_WORDS[i]}\"\n\t\tcase \"$w\" in\n\t\t%s) i=$((i + 1)) ;;\n\t\t-*) ;;\n\t\t*) cmd=\"${cmd:+$cmd }$w\" ;;\n\t\tesac\n\tdone\n", strings.Join(valueFlags, "|"))
		writeCase(&b, table)
		fmt.Fprintf(&b, "\tCOMPREPLY=($(compgen -W \"$words\" -- \"$cur\"))\n}\ncomplete -F _%s_complete %s\n", fn, name)
	case "zsh":
		fmt.Fprintf(&b, "#compdef %[1]s\n# zsh completion for %[1]s. Load it after compinit with: source <(%[1]s completion zsh)\n", name)
		fmt.Fprintf(&b, "_%s_complete() {\n\tlocal cmd=\"\" w=\"\" list=\"\" i\n", fn)
		fmt.Fprintf(&b, "\tfor ((i = 2; i < CURRENT; i++)); do\n\t\tw=\"${words[i]}\"\n\t\tcase \"$w\" in\n\t\t%s) i=$((i + 1)) ;;\n\t\t-*) ;;\n\t\t*) cmd=\"${cmd:+$cmd }$w\" ;;\n\t\tesac\n\tdone\n", strings.Join(valueFlags, "|"))
		var c strings.Builder
		writeCase(&c, table)
		b.WriteString(strings.ReplaceAll(c.String(), "words=", "list="))
		fmt.Fprintf(&b, "\tcompadd -- ${=list}\n}\ncompdef _%s_complete %s\n", fn, name)
	case "fish":
		fmt.Fprintf(&b, "# fish completion for %[1]s. Load it with: %[1]s completion fish | source\n", name)
		fmt.Fprintf(&b, "function __%s_words\n\tset -l tokens (commandline -opc)\n\tset -e tokens[1]\n\tset -l cmd\n\tset -l skip 0\n", fn)
		fmt.Fprintf(&b, "\tfor w in $tokens\n\t\tif test $skip = 1\n\t\t\tset skip 0\n\t\t\tcontinue\n\t\tend\n\t\tswitch $w\n\t\t\tcase %s\n\t\t\t\tset skip 1\n\t\t\tcase '-*'\n\t\t\tcase '*'\n\t\t\t\tset -a cmd $w\n\t\tend\n\tend\n", strings.Join(valueFlags, " "))
		b.WriteString("\tswitch \"$cmd\"\n")
		for _, p := range paths(table) {
			fmt.Fprintf(&b, "\t\tcase '%s' '%s *'\n\t\t\tprintf '%%s\\n' %s\n", p, p, strings.Join(table[p], " "))
		}
		fmt.Fprintf(&b, "\t\tcase '*'\n\t\t\tprintf '%%s\\n' %s\n\tend\nend\ncomplete -c %s -f -a '(__%s_words)'\n", strings.Join(table[""], " "), name, fn)
	case "powershell":
		fmt.Fprintf(&b, "# PowerShell completion for %[1]s. Load it with: %[1]s completion powershell | Out-String | Invoke-Expression\n", name)
		fmt.Fprintf(&b, "Register-ArgumentCompleter -Native -CommandName '%s' -ScriptBlock {\n\tparam($wordToComplete, $commandAst, $cursorPosition)\n\t$table = @{\n", name)
		for _, p := range append([]string{""}, paths(table)...) {
			fmt.Fprintf(&b, "\t\t'%s' = '%s'\n", p, strings.Join(table[p], " "))
		}
		fmt.Fprintf(&b, "\t}\n\t$valueFlags = @('%s')\n", strings.Join(valueFlags, "', '"))
		b.WriteString(`	$tokens = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.ToString() })
	if ($wordToComplete -ne '') { $tokens = @($tokens | Select-Object -SkipLast 1) }
	$cmd = @()
	for ($i = 0; $i -lt $tokens.Count; $i++) {
		if ($valueFlags -contains $tokens[$i]) { $i++ }
		elseif (-not $tokens[$i].StartsWith('-')) { $cmd += $tokens[$i] }
	}
	while ($cmd.Count -gt 0 -and -not $table.ContainsKey($cmd -join ' ')) { $cmd = @($cmd | Select-Object -SkipLast 1) }
	$table[$cmd -join ' '] -split ' ' | Where-Object { $_ -like "$wordToComplete*" } |
		ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}
`)
	default:
		return usageErr("unknown shell %q: use %s", inv.pos[0], strings.Join(shells, ", "))
	}
	_, err := a.Stdout.Write([]byte(b.String()))
	return err
}

// writeCase writes the bash/zsh `case` that sets $words from $cmd.
func writeCase(b *strings.Builder, table map[string][]string) {
	b.WriteString("\tcase \"$cmd\" in\n")
	for _, p := range paths(table) {
		fmt.Fprintf(b, "\t\"%s\" | \"%s \"*) words=\"%s\" ;;\n", p, p, strings.Join(table[p], " "))
	}
	fmt.Fprintf(b, "\t*) words=\"%s\" ;;\n\tesac\n", strings.Join(table[""], " "))
}
