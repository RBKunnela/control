//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// chdirAs makes logical the working directory as a shell's cd into it does:
// the kernel's is where its links lead, and PWD names logical as spelled.
func chdirAs(t *testing.T, logical string) {
	t.Helper()
	t.Chdir(logical)
	t.Setenv("PWD", logical)
}

// TestSuperviseOfARelativePathPastALinkKeepsOneDigest: with b/findings
// holding refund version 1 under one digest, a/findings empty, and the
// working directory entered through b/link, which leads to a/findings,
// supervise of the edited procedure with --findings ../findings is refused
// naming b/findings by its absolute path, and b/findings, the directory a
// writer given that path opens, is left as it was.
func TestSuperviseOfARelativePathPastALinkKeepsOneDigest(t *testing.T) {
	tr := newSupTree(t)
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	tr.closeRun(t, tr.run)
	a, b, _ := tr.linkedFindings(t)
	if code, stdout, stderr := invoke(t, tr.argsTo(b, "--evidence", x)...); code != exitOK {
		t.Fatalf("supervise into b/findings: exit %d, stderr %q, stdout %q", code, stderr, stdout)
	}
	before := dirBytes(t, b)
	tr.editProcedure(t)
	chdirAs(t, filepath.Join(tr.dir, "b", "link"))
	supRefused(t, tr.argsTo("../findings", "--evidence", x), "--findings "+strconv.Quote(b)+": ", "refund", "another digest")
	after := dirBytes(t, b)
	for name, body := range before {
		if after[name] != body {
			t.Errorf("b/findings %s changed under the refusal:\n%q\nwant\n%q", name, after[name], body)
		}
	}
	if len(after) != len(before) {
		t.Errorf("b/findings holds %d files after the refusal, want %d", len(after), len(before))
	}
	noFindingsLog(t, a)
}

// TestObserveImportOfARelativePathPastALinkIsExportedByIt: with the working
// directory entered through b/link, which leads to the log directory a/log
// names, observe import --log ../log writes b/log, and observe export ../log
// reads that log and names its live segment by its absolute path.
func TestObserveImportOfARelativePathPastALinkIsExportedByIt(t *testing.T) {
	tr := newObserveTree(t)
	base := filepath.Dir(tr.log)
	if err := os.Mkdir(filepath.Join(base, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tr.log, filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	chdirAs(t, filepath.Join(base, "b", "link"))
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", tr.source, "--log", "../log", tr.input); code != exitOK {
		t.Fatalf("the import of ../log: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if names, err := os.ReadDir(tr.log); err != nil || len(names) != 0 {
		t.Errorf("the directory the kernel reaches holds %v, %v; want nothing", names, err)
	}
	code, stdout, stderr := invoke(t, "observe", "export", "../log")
	if code != exitOK || stderr != "" {
		t.Fatalf("observe export ../log: exit %d, stderr %q", code, stderr)
	}
	if got, want := headerFile(t, stdout), filepath.Join(base, "b", "log", segmentlog.LiveName); got != want {
		t.Errorf("observe export ../log: the header names %q, want %q", got, want)
	}
}

// TestObserveExportOfNoPathIsRefused: observe export "" is refused, exit 2,
// writing nothing, though the working directory holds a log.
func TestObserveExportOfNoPathIsRefused(t *testing.T) {
	tr := newObserveTree(t)
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK {
		t.Fatalf("the import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	t.Chdir(tr.log)
	code, stdout, stderr := invoke(t, "observe", "export", "")
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "no directory") {
		t.Errorf(`observe export "": exit %d, stdout %q, stderr %q; want 2 naming no directory, nothing written`, code, stdout, stderr)
	}
}

// TestCoverageOfAnAbsentDescriptorPastALinkReadsItsLog: a removed egress
// descriptor whose --log is spelled past a link and "..", where the kernel
// reaches no directory and the text names the egress log, is refused as
// that log spelled plainly is.
func TestCoverageOfAnAbsentDescriptorPastALinkReadsItsLog(t *testing.T) {
	tr := newCoverageTree(t, "")
	egress, egressLog := importFreshEgress(t, tr)
	tr.importFresh(t)
	if err := os.Remove(egress); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tr.dir, "x", "y"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tr.dir, "x", "y"), filepath.Join(tr.dir, "link")); err != nil {
		t.Fatal(err)
	}
	want := "--source " + strconv.Quote(egress) + ": absent, and its log holds records of kind \"egress-access-log\""
	for _, log := range []string{egressLog, tr.dir + "/link/../egress-log"} {
		code, stdout, stderr := invoke(t, tr.args("--source", egress, "--log", log)...)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("--log %s: exit %d, stdout %q, stderr %q; want 2 saying %q", log, code, stdout, stderr, want)
		}
	}
}

// TestCoverageMatchesLogsByTheDirectoryRead: an OpenTelemetry source whose
// log also holds an egress source's records stays refused when the egress
// descriptor's --log is spelled past a link and "..": the kernel reaches the
// shared log by it, through x/egress-log, a link to it, while its text names
// the egress log, the directory read.
func TestCoverageMatchesLogsByTheDirectoryRead(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	egress, egressLog := importFreshEgress(t, tr)
	input := filepath.Join(tr.dir, "egress.jsonl")
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", egress, "--log", tr.log, input); code != exitFail {
		t.Fatalf("import into the shared log: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if err := os.MkdirAll(filepath.Join(tr.dir, "x", "y"), 0o700); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"link": filepath.Join(tr.dir, "x", "y"), filepath.Join("x", "egress-log"): tr.log} {
		if err := os.Symlink(target, filepath.Join(tr.dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	want := egressRefusal(tr.source)
	for _, log := range []string{egressLog, tr.dir + "/link/../egress-log"} {
		code, stdout, stderr := invoke(t, tr.args("--source", egress, "--log", log)...)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("the egress descriptor with --log %s: exit %d, stdout %q, stderr %q; want 2 saying %q", log, code, stdout, stderr, want)
		}
	}
}

// TestCoverageOfALogPastADanglingLinkReadsItsLog: a present source whose
// --log is spelled past a link and "..", where the kernel reaches no
// directory and the text names the source's log, maps as that log spelled
// plainly does, and a relative --log entered through a link does the same.
func TestCoverageOfALogPastADanglingLinkReadsItsLog(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	if err := os.MkdirAll(filepath.Join(tr.dir, "x", "y"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tr.dir, "x", "y"), filepath.Join(tr.dir, "link")); err != nil {
		t.Fatal(err)
	}
	args := func(log string) []string {
		return []string{"coverage", "--inventory", tr.inventory, "--source", tr.source, "--log", log, "--plane", tr.plane}
	}
	plainCode, plain, plainErr := invoke(t, args(tr.log)...)
	if plainCode == exitUsage || !strings.Contains(plain, "source agent-runtime: observed") {
		t.Fatalf("coverage --log %s: exit %d, stderr %q, stdout\n%s\nwant the source observed", tr.log, plainCode, plainErr, plain)
	}
	past := tr.dir + "/link/../log"
	if code, stdout, stderr := invoke(t, args(past)...); code != plainCode || stdout != plain || stderr != plainErr {
		t.Errorf("coverage --log %s: exit %d, stderr %q, stdout\n%s\nwant exit %d and the map of --log %s", past, code, stderr, stdout, plainCode, tr.log)
	}
	chdirAs(t, filepath.Join(tr.dir, "link"))
	if code, stdout, stderr := invoke(t, args("../log")...); code != plainCode || stdout != plain || stderr != plainErr {
		t.Errorf("coverage --log ../log through link: exit %d, stderr %q, stdout\n%s\nwant exit %d and the map of --log %s", code, stderr, stdout, plainCode, tr.log)
	}
}
