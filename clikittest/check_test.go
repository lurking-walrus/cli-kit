package clikittest

import (
	"testing"

	clikit "github.com/lurking-walrus/cli-kit"
)

func TestScopeDeclarationsAreChecked(t *testing.T) {
	view := clikit.Scope{Name: "view", Allows: "look"}
	for name, cfg := range map[string]clikit.Config{
		"duplicate":          {Scopes: []clikit.Scope{view, view}},
		"space in a name":    {Scopes: []clikit.Scope{{Name: "a b", Allows: "x"}}},
		"no Allows":          {Scopes: []clikit.Scope{{Name: "view"}}},
		"unknown default":    {Scopes: []clikit.Scope{view}, DefaultScope: "control"},
		"default, no offers": {DefaultScope: "view"},
	} {
		if len(scopeProblems(cfg)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, cfg := range []clikit.Config{{}, {Scopes: []clikit.Scope{view}, DefaultScope: "view"}} {
		if p := scopeProblems(cfg); len(p) != 0 {
			t.Errorf("refused: %v", p)
		}
	}
}
