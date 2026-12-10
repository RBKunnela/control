package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// TestEveryReachRootNeedsAFileOfItsOwn: the files of one root prefix do
// not stand for the others, however many of them there are.
func TestEveryReachRootNeedsAFileOfItsOwn(t *testing.T) {
	var names []string
	for range reachRoots {
		names = append(names, "react_"+strings.Repeat("x", len(names))+".go")
	}
	if got, want := rootsWithoutAFile(names), slices.DeleteFunc(slices.Clone(reachRoots), func(p string) bool { return p == "react" }); !slices.Equal(got, want) {
		t.Errorf("roots without a file among %d react files = %q, want %q", len(names), got, want)
	}
	if got := rootsWithoutAFile(append(names, "stops.go", "approvals.go", "console.go", "hook.go", "notify.go", "pause.go", "route.go",
		"runs.go", "supervise.go")); len(got) != 0 {
		t.Errorf("roots without a file when each has one = %q, want none", got)
	}
}

// TestTheReachCheckFollowsWhatMayChangeAVariable plants a react file that
// reads a package-level variable, and an init of the history file that
// takes its address and stores through it, or calls a method on it, with a
// helper of the reviews log; the check finds the path through the variable,
// and none when the init changes another variable the same way.
func TestTheReachCheckFollowsWhatMayChangeAVariable(t *testing.T) {
	export := exportData(t)
	funcs := "package main\n\nvar hook func() string\n\nvar other func() string\n"
	holders := "package main\n\ntype holder struct{ f func() string }\n\nfunc (h *holder) set(f func() string) { h.f = f }\n\n" +
		"func (h *holder) get() string { return h.f() }\n\nvar hook holder\n\nvar other holder\n"
	for name, c := range map[string]struct {
		util, react, init, path string
	}{
		"the address of the variable":  {funcs, "hook()", "p := &hook; *p = historyKind", "react.go:3:1 -> util.go:3:1 -> findings_history.go:7:1"},
		"the address of another":       {funcs, "hook()", "p := &other; *p = historyKind", ""},
		"a method on the variable":     {holders, "hook.get()", "hook.set(historyKind)", "react.go:3:1 -> util.go:9:1 -> findings_history.go:7:1"},
		"a method on another variable": {holders, "hook.get()", "other.set(historyKind)", ""},
	} {
		srcs := map[string]string{
			"findings_history.go": "package main\n\nimport \"" + brand.ModulePath + "/internal/reviewlog\"\n\n" +
				"func historyKind() string { return reviewlog.LogKind }\n\nfunc init() { " + c.init + " }\n",
			"util.go":  c.util,
			"react.go": "package main\n\nfunc reactLabel() string { return " + c.react + " }\n",
			"main.go":  "package main\n\nfunc main() { _ = historyKind() }\n",
		}
		fset, files, info, pkg, err := checkMain(export, srcs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		found := reviewReach(fset, files, info, pkg, nil)
		if c.path != "" && (len(found) != 1 || !strings.HasPrefix(found[0], c.path)) {
			t.Errorf("%s: found %q, want the path %s", name, found, c.path)
		}
		if c.path == "" && len(found) != 0 {
			t.Errorf("%s: found %q, want none", name, found)
		}
	}
}
