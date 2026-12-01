//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// argsTo is the supervise command line of the tree's run writing to the
// findings log findings.
func (tr supTree) argsTo(findings string, extra ...string) []string {
	return append([]string{"supervise", "--procedure", tr.procedure, "--runs", tr.runs, "--run", tr.run,
		"--findings", findings}, extra...)
}

// linkedFindings makes <dir>/a/findings, <dir>/b and the link b/link naming
// a/findings, and returns a/findings, b/findings and
// <dir>/b/link/../findings, which the kernel follows to a/findings while its
// text, cleaned, names b/findings.
func (tr supTree) linkedFindings(t *testing.T) (a, b, past string) {
	t.Helper()
	ownerDir(t, filepath.Join(tr.dir, "a"))
	ownerDir(t, filepath.Join(tr.dir, "b"))
	a, b = ownerDir(t, filepath.Join(tr.dir, "a", "findings")), filepath.Join(tr.dir, "b", "findings")
	if err := os.Symlink(a, filepath.Join(tr.dir, "b", "link")); err != nil {
		t.Fatal(err)
	}
	return a, b, tr.dir + "/b/link/../findings"
}

// editProcedure changes the procedure under its id and version.
func (tr supTree) editProcedure(t *testing.T) {
	t.Helper()
	writeFixture(t, tr.procedure, strings.Replace(supProcedure, `"deadline_seconds":600`, `"deadline_seconds":601`, 1))
}

// dirBytes is every file in dir by name with its bytes.
func dirBytes(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // G304: a path in this test's own directory
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(raw)
	}
	return out
}

// TestSupervisePastALinkKeepsOneDigest: with b/findings holding refund
// version 1 under one digest and a/findings empty, supervise of the edited
// procedure is refused whether --findings names b/findings or spells it past
// b/link, which the kernel follows to a/findings, and b/findings is left as
// it was.
func TestSupervisePastALinkKeepsOneDigest(t *testing.T) {
	tr := newSupTree(t)
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	tr.closeRun(t, tr.run)
	a, b, past := tr.linkedFindings(t)
	if code, stdout, stderr := invoke(t, tr.argsTo(b, "--evidence", x)...); code != exitOK {
		t.Fatalf("supervise into b/findings: exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	before := dirBytes(t, b)
	tr.editProcedure(t)
	for _, findings := range []string{b, past} {
		supRefused(t, tr.argsTo(findings, "--evidence", x), "refund", "another digest")
	}
	after := dirBytes(t, b)
	for name, body := range before {
		if after[name] != body {
			t.Errorf("b/findings %s changed under the refusals:\n%q\nwant\n%q", name, after[name], body)
		}
	}
	if len(after) != len(before) {
		t.Errorf("b/findings holds %d files after the refusals, want %d", len(after), len(before))
	}
	noFindingsLog(t, a)
}

// TestSupervisePastALinkMakesTheDirectoryItsTextNames: with a/findings
// holding refund version 1 under one digest and b/findings absent, supervise
// of the edited procedure with --findings spelled past b/link, which the
// kernel follows to a/findings, makes b/findings and writes its report
// there, as a new log holds no other digest.
func TestSupervisePastALinkMakesTheDirectoryItsTextNames(t *testing.T) {
	tr := newSupTree(t)
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	tr.closeRun(t, tr.run)
	a, b, past := tr.linkedFindings(t)
	if code, stdout, stderr := invoke(t, tr.argsTo(a, "--evidence", x)...); code != exitOK {
		t.Fatalf("supervise into a/findings: exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	tr.editProcedure(t)
	if code, stdout, stderr := invoke(t, tr.argsTo(past, "--evidence", x)...); code != exitOK {
		t.Fatalf("supervise past b/link: exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	if n := len(readLog(t, b)); n != 1 {
		t.Errorf("b/findings holds %d records, want the one report of the edited procedure", n)
	}
	if n := len(readLog(t, a)); n != 1 {
		t.Errorf("a/findings holds %d records, want its one report", n)
	}
}
