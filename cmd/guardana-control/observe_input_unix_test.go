//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// inputTrees builds an observe tree of each sensor kind, its input owner-only.
var inputTrees = map[string]func(t *testing.T, trust string, mode os.FileMode) observeTree{
	"process": processTree,
	"egress":  egressTree,
}

// Independent trust states that the agent cannot write the input, so an
// input in a directory group or others may write, which lets them rename a
// file of their own over its name, is refused unless the directory is sticky,
// and so is a symbolic link at the name; nothing is written either way. The
// refusal names the directory with every link on its path followed.
func TestObserveImportRefusesAnIndependentInputAnotherCanSwap(t *testing.T) {
	for kind, tree := range inputTrees {
		tr := tree(t, "TRUST_INDEPENDENT", 0o600)
		dir, err := filepath.EvalSymlinks(inputIn(t, &tr, 0o777))
		if err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := invoke(t, tr.importArgs()...)
		want := fmt.Sprintf("input %s: files: group or others may write the directory, and it is not sticky: %s, mode 0777",
			strconv.Quote(tr.input), strconv.Quote(dir))
		refusedNothingWritten(t, kind+", a 0777 directory", tr, code, stdout, stderr, want)

		tr = tree(t, "TRUST_INDEPENDENT", 0o600)
		link := filepath.Join(t.TempDir(), "input.jsonl")
		if err := os.Symlink(tr.input, link); err != nil {
			t.Fatal(err)
		}
		tr.input = link
		code, stdout, stderr = invoke(t, tr.importArgs()...)
		want = fmt.Sprintf("input %s: files: a symbolic link stands at the name", strconv.Quote(link))
		refusedNothingWritten(t, kind+", a link", tr, code, stdout, stderr, want)
	}
}

// inputIn moves the tree's input into a directory of its own, apart from the
// log's, at mode dir, and returns that directory.
func inputIn(t *testing.T, tr *observeTree, dir os.FileMode) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "in")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(d, filepath.Base(tr.input))
	if err := os.Rename(tr.input, moved); err != nil {
		t.Fatal(err)
	}
	tr.input = moved
	chmod(t, d, dir)
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) }) //nolint:gosec // G302: as t.TempDir leaves it
	return d
}

func refusedNothingWritten(t *testing.T, name string, tr observeTree, code int, stdout, stderr, want string) {
	t.Helper()
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 saying %q", name, code, stdout, stderr, want)
	}
	if _, err := os.Stat(filepath.Join(tr.log, segmentlog.ManifestName)); err == nil {
		t.Errorf("%s: the log was written", name)
	}
}

// A sticky directory others may write, a directory only its owner may write,
// and under platform trust a shared directory and a link, are each imported.
func TestObserveImportReadsAnInputNoOtherAccountCanSwap(t *testing.T) {
	for kind, tree := range inputTrees {
		for name, c := range map[string]struct {
			trust string
			dir   os.FileMode
			link  bool
		}{
			"independent, a sticky 0777 directory": {"TRUST_INDEPENDENT", 0o777 | os.ModeSticky, false},
			"independent, a 0755 directory":        {"TRUST_INDEPENDENT", 0o755, false},
			"platform, a 0777 directory":           {"TRUST_PLATFORM", 0o777, false},
			"platform, a link":                     {"TRUST_PLATFORM", 0o700, true},
		} {
			tr := tree(t, c.trust, 0o600)
			inputIn(t, &tr, c.dir)
			if c.link {
				link := filepath.Join(t.TempDir(), "input.jsonl")
				if err := os.Symlink(tr.input, link); err != nil {
					t.Fatal(err)
				}
				tr.input = link
			}
			code, stdout, stderr := invoke(t, tr.importArgs()...)
			if code == exitUsage || counted(t, stdout, "written") != 3 {
				t.Errorf("%s, %s: exit %d, stdout %q, stderr %q; want three written", kind, name, code, stdout, stderr)
			}
		}
	}
}
