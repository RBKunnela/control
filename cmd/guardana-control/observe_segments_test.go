package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/segmentlog"
)

// TestObserveImportRefusesTheSingleFile: a --log directory holding the
// single-file log is refused, naming the directory a log of segments takes,
// and the file and the directory are left as they were.
func TestObserveImportRefusesTheSingleFile(t *testing.T) {
	tr := newObserveTree(t)
	single := filepath.Join(tr.log, observelog.FileName)
	if err := os.WriteFile(single, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := invoke(t, tr.importArgs()...)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "give --log a new directory") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 2 naming the directory a log of segments takes", code, stdout, stderr)
	}
	names, err := os.ReadDir(tr.log)
	if err != nil || len(names) != 1 {
		t.Errorf("the refused import left %v, %v; want the single file alone", names, err)
	}
	if info, err := os.Stat(single); err != nil || info.Size() != 0 {
		t.Errorf("the single file after the refusal: %v, %v", info, err)
	}
}

// TestObserveImportRefusesAnotherProjectsSource: a log one project's source
// made is refused to another project's source, which writes nothing in it.
func TestObserveImportRefusesAnotherProjectsSource(t *testing.T) {
	tr := newObserveTree(t)
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK {
		t.Fatalf("the first import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	live := filepath.Join(tr.log, segmentlog.LiveName)
	before, err := os.ReadFile(live) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tr.source)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(tr.source), "other.json")
	writeFixture(t, other, strings.Replace(string(raw), `"project-a"`, `"project-b"`, 1))
	code, stdout, stderr := invoke(t, "observe", "import", "--source", other, "--log", tr.log, tr.input)
	const want = `the source's descriptor names tenant "tenant-a" and project "project-b"`
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("exit %d, stdout %q, stderr %q; want 2 saying %q", code, stdout, stderr, want)
	}
	after, err := os.ReadFile(live) //nolint:gosec // G304: the test's own temporary directory
	if err != nil || string(after) != string(before) {
		t.Errorf("the refused import changed the log: %v", err)
	}
}

// sealFirstWrite writes the last import report of the log in dir again
// under a segment bound of one byte, which seals what the log held into
// segment 1.
func sealFirstWrite(t *testing.T, dir string) {
	t.Helper()
	read, err := observelog.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	last := read.Records[len(read.Records)-1].GetImportReport()
	log, err := observelog.Open(observelog.Config{Dir: dir, Tenant: last.GetTenantId(), Project: last.GetProjectId(),
		SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Write(context.Background(), nil, last); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestCoverageSaysAPrunedLogIsNotWhole: once a segment of the source's log is
// pruned, coverage reads what is left, names the source's log not whole with
// the count of segments pruned, and exits 1.
func TestCoverageSaysAPrunedLogIsNotWhole(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	sealFirstWrite(t, tr.log)
	if code, _, stderr := invoke(t, tr.args("--plane", tr.plane)...); code != exitOK {
		t.Fatalf("coverage with a segment sealed: exit %d, stderr %q", code, stderr)
	}
	if _, err := segmentlog.Prune(tr.log, 1, 1<<20, time.Now); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := invoke(t, tr.args("--plane", tr.plane)...)
	const want = "log of agent-runtime not whole: 1 segment(s) of it were pruned, so what it holds is not the source's whole log\n"
	if code != exitFail || stderr != "" || !strings.Contains(stdout, want) {
		t.Errorf("coverage of a pruned log: exit %d, stdout %q, stderr %q; want 1 saying %q", code, stdout, stderr, want)
	}
}

// TestCoverageRefusesSegmentsNoManifestNames: a log directory holding the
// live segment and no manifest is damage, never a source not heard yet.
func TestCoverageRefusesSegmentsNoManifestNames(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	if err := os.Remove(filepath.Join(tr.log, segmentlog.ManifestName)); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := invoke(t, tr.args("--plane", tr.plane)...)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "no manifest names them") {
		t.Errorf("coverage of segments with no manifest: exit %d, stdout %q, stderr %q; want 2 naming the damage", code, stdout, stderr)
	}
}

// TestCoverageRefusesSegmentsBesideTheSingleFile: a log directory holding
// the single-file log and a segment no manifest names is damage, never the
// single file read alone.
func TestCoverageRefusesSegmentsBesideTheSingleFile(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	if err := os.Remove(filepath.Join(tr.log, segmentlog.ManifestName)); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(tr.log, observelog.FileName), "")
	code, stdout, stderr := invoke(t, tr.args("--plane", tr.plane)...)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "no manifest names them") {
		t.Errorf("coverage of the single file beside segments: exit %d, stdout %q, stderr %q; want 2 naming the damage", code, stdout, stderr)
	}
}

// TestSuperviseSaysWhatRestsOnAPrunedSourceIsNotChecked: a source whose log
// had a segment pruned is read for what is left, and the rules that read its
// reports are not checked, naming the count, which its own line on standard
// output names too; supervise exits 1, never 2.
func TestSuperviseSaysWhatRestsOnAPrunedSourceIsNotChecked(t *testing.T) {
	end := supBase.Add(5 * time.Second)
	tr := newSupTree(t)
	writeFixture(t, tr.procedure, supProcedure02)
	descriptor, log := tr.source(t)
	tr.importSpans(t, descriptor, log, spansLine(toolSpan("00f067aa0ba90001", "search_docs", tr.run, 1, end)), 0, 0)
	sealFirstWrite(t, log)
	if _, err := segmentlog.Prune(log, 1, 1<<20, time.Now); err != nil {
		t.Fatal(err)
	}
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	tr.closeRun(t, tr.run)
	code, stdout, stderr := invoke(t, tr.args("--evidence", x, "--source", descriptor, "--log", log)...)
	if code != exitFail || stderr != "" {
		t.Fatalf("supervise over a pruned source: exit %d, stderr %q, stdout\n%s\nwant 1", code, stderr, stdout)
	}
	const why = `source "agent-runtime" is in doubt: 1 segment(s) of its log were pruned, so what it holds is not its whole log`
	if want := "\nsource agent-runtime: 1 segment(s) of its log were pruned\n"; !strings.Contains(stdout, want) {
		t.Errorf("stdout does not hold %q:\n%s", want, stdout)
	}
	for _, rule := range []string{"STEP_OUTSIDE_PROCEDURE", "DENIED_ACTION_RETRIED_AROUND"} {
		if want := "rule " + rule + " not checked: " + why; !strings.Contains(stdout, want) {
			t.Errorf("stdout does not hold %q:\n%s", want, stdout)
		}
	}
}

// TestCoverageRefusesAnAbsentSourceWhoseLogWasPruned: a removed descriptor
// whose log had a segment pruned is refused, since what the pruned segment
// held, an egress source's hosts among it, is unknown; with the log whole
// the same removed descriptor only leaves the path not covered.
func TestCoverageRefusesAnAbsentSourceWhoseLogWasPruned(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	sealFirstWrite(t, tr.log)
	if err := os.Remove(tr.source); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := invoke(t, tr.args()...); code != exitFail || stderr != "" {
		t.Fatalf("coverage with the descriptor removed and the log whole: exit %d, stderr %q; want 1", code, stderr)
	}
	if _, err := segmentlog.Prune(tr.log, 1, 1<<20, time.Now); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := invoke(t, tr.args()...)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "absent, and 1 segment(s) of its log were pruned") {
		t.Errorf("coverage of an absent source with a pruned log: exit %d, stdout %q, stderr %q; want 2 naming the prune", code, stdout, stderr)
	}
}

// TestObserveExportRefusesASegmentOrBothForms: a segment named on its own
// exits 2 naming the log's directory, and a directory holding a log of
// segments and the single file exits 2 naming both, with nothing written.
func TestObserveExportRefusesASegmentOrBothForms(t *testing.T) {
	tr := newObserveTree(t)
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK {
		t.Fatalf("the import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr := invoke(t, "observe", "export", filepath.Join(tr.log, segmentlog.LiveName))
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "segment of a log") || !strings.Contains(stderr, strconv.Quote(tr.log)) {
		t.Errorf("observe export of the live segment: exit %d, stdout %q, stderr %q; want 2 naming the log's directory", code, stdout, stderr)
	}
	writeFixture(t, filepath.Join(tr.log, observelog.FileName), "")
	code, stdout, stderr = invoke(t, "observe", "export", tr.log)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "holds the single-file log and a log of segments") {
		t.Errorf("observe export of a directory holding both forms: exit %d, stdout %q, stderr %q; want 2 naming both", code, stdout, stderr)
	}
}

// TestObserveExportJudgesASegmentPastALink: a segment named past a link and
// "..", whose text cleans to a directory that does not exist, exits 2 as a
// segment of the log the kernel reaches; the log's directory holding only
// the single file exits 2 naming the file to export.
func TestObserveExportJudgesASegmentPastALink(t *testing.T) {
	tr := newObserveTree(t)
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK {
		t.Fatalf("the import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	b := filepath.Join(filepath.Dir(tr.log), "b")
	if err := os.Mkdir(b, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tr.log, filepath.Join(b, "link")); err != nil {
		t.Fatal(err)
	}
	past := b + "/link/../log/" + segmentlog.LiveName
	code, stdout, stderr := invoke(t, "observe", "export", past)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "segment of a log") {
		t.Errorf("observe export of %s: exit %d, stdout %q, stderr %q; want 2 naming the log's directory", past, code, stdout, stderr)
	}
	single := t.TempDir()
	writeFixture(t, filepath.Join(single, observelog.FileName), "")
	code, stdout, stderr = invoke(t, "observe", "export", single)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "export the file by its path") {
		t.Errorf("observe export of the single file's directory: exit %d, stdout %q, stderr %q; want 2 naming the file", code, stdout, stderr)
	}
}
