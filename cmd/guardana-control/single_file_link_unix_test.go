//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/segmentlog"
)

// singleFileLayout makes <base>/a/x, <base>/b and the link b/link naming
// a/x, puts body as name in <base>/<holder>/<dir>, and enters b/link as a
// shell's cd does: "../<dir>" reaches a/<dir> by the kernel while its text
// names b/<dir>. It returns b/<dir> and a/<dir>.
func singleFileLayout(t *testing.T, base, holder, dir, name, body string) (b, a string) {
	t.Helper()
	for _, d := range []string{"a", filepath.Join("a", "x"), "b", filepath.Join(holder, dir)} {
		ownerDir(t, filepath.Join(base, d))
	}
	writeFixture(t, filepath.Join(base, holder, dir, name), body)
	if err := os.Symlink(filepath.Join(base, "a", "x"), filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	chdirAs(t, filepath.Join(base, "b", "link"))
	return filepath.Join(base, "b", dir), filepath.Join(base, "a", dir)
}

// unchangedDir fails unless dir holds what before held, byte for byte.
func unchangedDir(t *testing.T, what, dir string, before map[string]string) {
	t.Helper()
	after := dirBytes(t, dir)
	if len(after) != len(before) {
		t.Errorf("%s: %s holds %d files, want %d", what, dir, len(after), len(before))
	}
	for name, body := range before {
		if after[name] != body {
			t.Errorf("%s: %s %s is %q, want %q", what, dir, name, after[name], body)
		}
	}
}

// absent fails unless nothing is at path.
func absent(t *testing.T, what, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s: %s is there (%v), want it absent", what, path, err)
	}
}

// TestObserveImportPastALinkRefusesTheSingleFileItsTextNames: with b/log
// holding the single-file log and the working directory entered through
// b/link, which leads to a/x, observe import --log ../log is refused, exit
// 2, naming b/log by its absolute path and what replaces it, and leaves b/log
// as it was.
func TestObserveImportPastALinkRefusesTheSingleFileItsTextNames(t *testing.T) {
	tr := newObserveTree(t)
	b, a := singleFileLayout(t, filepath.Dir(tr.log), "b", "log", observelog.FileName, "")
	before := dirBytes(t, b)
	code, stdout, stderr := invoke(t, "observe", "import", "--source", tr.source, "--log", "../log", tr.input)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "single-file log") ||
		!strings.Contains(stderr, strconv.Quote(b)) || !strings.Contains(stderr, "give --log a new directory") {
		t.Errorf("the import of ../log: exit %d, stdout %q, stderr %q; want 2 refusing the single file in %s", code, stdout, stderr, b)
	}
	unchangedDir(t, "the refused import", b, before)
	absent(t, "the refused import", a)
}

// TestObserveImportPastALinkWritesTheDirectoryItsTextNames: with a/log
// holding the single-file log, b/log absent and the working directory
// entered through b/link, observe import --log ../log makes b/log a log of
// segments and leaves a/log, which the kernel reaches, as it was.
func TestObserveImportPastALinkWritesTheDirectoryItsTextNames(t *testing.T) {
	tr := newObserveTree(t)
	b, a := singleFileLayout(t, filepath.Dir(tr.log), "a", "log", observelog.FileName, "")
	before := dirBytes(t, a)
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", tr.source, "--log", "../log", tr.input); code != exitOK {
		t.Fatalf("the import of ../log: exit %d, stdout %q, stderr %q; want b/log written", code, stdout, stderr)
	}
	if _, err := os.Lstat(filepath.Join(b, segmentlog.ManifestName)); err != nil {
		t.Errorf("b/log after the import holds no manifest: %v", err)
	}
	unchangedDir(t, "the import", a, before)
}

// TestSupervisePastALinkRefusesTheSingleFileItsTextNames: with b/findings
// holding the single-file findings log and the working directory entered
// through b/link, which leads to a/x, supervise --findings ../findings is
// refused naming b/findings by its absolute path and what replaces it, and
// leaves b/findings as it was.
func TestSupervisePastALinkRefusesTheSingleFileItsTextNames(t *testing.T) {
	tr := newSupTree(t)
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	tr.closeRun(t, tr.run)
	b, a := singleFileLayout(t, tr.dir, "b", "findings", "findings.jsonl", singleFindingsLine)
	before := dirBytes(t, b)
	supRefused(t, tr.argsTo("../findings", "--evidence", x), "single-file log", strconv.Quote(b), "give --findings a new directory")
	unchangedDir(t, "the refused supervise", b, before)
	absent(t, "the refused supervise", a)
}

// TestSupervisePastALinkWritesTheDirectoryItsTextNames: with a/findings
// holding the single-file findings log, b/findings absent and the working
// directory entered through b/link, supervise --findings ../findings writes
// its report to b/findings and leaves a/findings as it was.
func TestSupervisePastALinkWritesTheDirectoryItsTextNames(t *testing.T) {
	tr := newSupTree(t)
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	tr.closeRun(t, tr.run)
	b, a := singleFileLayout(t, tr.dir, "a", "findings", "findings.jsonl", singleFindingsLine)
	before := dirBytes(t, a)
	if code, stdout, stderr := invoke(t, tr.argsTo("../findings", "--evidence", x)...); code != exitOK {
		t.Fatalf("supervise --findings ../findings: exit %d, stdout %q, stderr %q; want b/findings written", code, stdout, stderr)
	}
	if n := len(readLog(t, b)); n != 1 {
		t.Errorf("b/findings holds %d records, want the run's one report", n)
	}
	unchangedDir(t, "the supervise", a, before)
}
