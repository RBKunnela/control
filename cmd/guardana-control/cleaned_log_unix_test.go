//go:build unix

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/segmentlog"
)

// plantPastLink makes <parent>/b/<name>, a directory holding only an empty
// manifest, and the link <parent>/b/link naming log, and returns
// <parent>/b/link/../<name>: the kernel follows it to log, while its text,
// cleaned, names the planted directory, which a writer given it opens.
func plantPastLink(t *testing.T, log string) string {
	t.Helper()
	parent, name := filepath.Dir(log), filepath.Base(log)
	planted := filepath.Join(parent, "b", name)
	if err := os.MkdirAll(planted, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(planted, segmentlog.ManifestName), "")
	if err := os.Symlink(log, filepath.Join(parent, "b", "link")); err != nil {
		t.Fatal(err)
	}
	return parent + "/b/link/../" + name
}

// headerFile is the file an export's header, its first line, names.
func headerFile(t *testing.T, stdout string) string {
	t.Helper()
	first, _, _ := strings.Cut(stdout, "\n")
	var header struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal([]byte(first), &header); err != nil {
		t.Fatalf("the header %q: %v", first, err)
	}
	return header.File
}

// TestObserveExportPastALinkReadsTheDirectoryItsTextNames: observe export
// of a log's directory spelled past a link and "..", where the text cleans
// to a directory holding only an empty manifest, refuses that manifest and
// writes nothing of the log the kernel reaches.
func TestObserveExportPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	tr := newObserveTree(t)
	if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK {
		t.Fatalf("the import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	past := plantPastLink(t, tr.log)
	code, stdout, stderr := invoke(t, "observe", "export", past)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "manifest") {
		t.Errorf("observe export %s: exit %d, stdout %q, stderr %q; want 2 refusing the manifest, nothing written", past, code, stdout, stderr)
	}
}

// TestFindingsExportPastALinkReadsTheDirectoryItsTextNames: findings export
// of a log spelled past a link and "..", where the text cleans to a
// directory holding only an empty manifest, refuses that manifest and
// writes nothing of the log the kernel reaches.
func TestFindingsExportPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	log := ownerDir(t, filepath.Join(t.TempDir(), "findings"))
	l, err := findinglog.Open(findinglog.Config{Dir: log, Tenant: "acme", Project: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	report := &findingv1alpha1.SuperviseReport{SchemaVersion: "0.1", TenantId: "acme", ProjectId: "orders",
		RunId: "run-" + strings.Repeat("0", 32), Procedure: &findingv1alpha1.ProcedureRef{
			ProcedureId: "refund", Version: "1", Digest: stopProcDigest},
		Read: &findingv1alpha1.ReadCounts{EventsTaken: 1}}
	if _, err := l.Write(context.Background(), nil, report); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	past := plantPastLink(t, log)
	code, stdout, stderr := invoke(t, "findings", "export", "--findings", past)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "manifest") {
		t.Errorf("findings export %s: exit %d, stdout %q, stderr %q; want 2 refusing the manifest, nothing written", past, code, stdout, stderr)
	}
}

// TestCoveragePastALinkReadsTheDirectoryItsTextNames: coverage of a source
// whose --log is spelled past a link and "..", where the text cleans to a
// directory holding only an empty manifest, refuses that manifest; with no
// directory there, it refuses the log as it refuses that directory named.
func TestCoveragePastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	tr := newCoverageTree(t, "")
	tr.importFresh(t)
	past := plantPastLink(t, tr.log)
	args := func(log string) []string {
		return []string{"coverage", "--inventory", tr.inventory, "--source", tr.source, "--log", log, "--plane", tr.plane}
	}
	code, stdout, stderr := invoke(t, args(past)...)
	if code != exitUsage || !strings.Contains(stderr, "manifest") {
		t.Errorf("coverage --log %s: exit %d, stderr %q, stdout\n%s\nwant 2 refusing the manifest", past, code, stderr, stdout)
	}
	cleaned := filepath.Join(tr.dir, "b", "log")
	if err := os.RemoveAll(cleaned); err != nil {
		t.Fatal(err)
	}
	for _, log := range []string{cleaned, past} {
		code, stdout, stderr := invoke(t, args(log)...)
		if code != exitUsage || !strings.Contains(stderr, "no such file or directory") {
			t.Errorf("coverage --log %s with no b/log: exit %d, stderr %q, stdout\n%s\nwant 2 naming the directory missing", log, code, stderr, stdout)
		}
	}
}

// TestObserveImportPastALinkIsExportedPastIt: observe import --log spelled
// past a link and ".." makes and writes the directory the text cleans to,
// and observe export of the same spelling reads that log, not the empty
// directory the kernel reaches.
func TestObserveImportPastALinkIsExportedPastIt(t *testing.T) {
	tr := newObserveTree(t)
	base := filepath.Dir(tr.log)
	if err := os.Mkdir(filepath.Join(base, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tr.log, filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	past := base + "/b/link/../log"
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", tr.source, "--log", past, tr.input); code != exitOK {
		t.Fatalf("the import past b/link: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if names, err := os.ReadDir(tr.log); err != nil || len(names) != 0 {
		t.Errorf("the directory the kernel reaches holds %v, %v; want nothing", names, err)
	}
	code, stdout, stderr := invoke(t, "observe", "export", past)
	if code != exitOK || stderr != "" {
		t.Fatalf("observe export %s: exit %d, stderr %q", past, code, stderr)
	}
	if got, want := headerFile(t, stdout), base+"/b/log/"+segmentlog.LiveName; got != want {
		t.Errorf("observe export %s: the header names %q, want %q", past, got, want)
	}
}

// TestALogPastALinkBeforeItsNameIsWrittenAndReadAlike: a log whose
// directory is reached through a link before its last element, with no
// "..", is imported and exported as one directory, the link's target.
func TestALogPastALinkBeforeItsNameIsWrittenAndReadAlike(t *testing.T) {
	tr := newObserveTree(t)
	base := filepath.Dir(tr.log)
	target := ownerDir(t, filepath.Join(base, "real"))
	if err := os.Symlink(target, filepath.Join(base, "L")); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(base, "L", "log")
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", tr.source, "--log", log, tr.input); code != exitOK {
		t.Fatalf("the import into L/log: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(target, "log", segmentlog.ManifestName)); err != nil {
		t.Errorf("real/log after the import into L/log: %v", err)
	}
	code, stdout, stderr := invoke(t, "observe", "export", log)
	if code != exitOK || stderr != "" || headerFile(t, stdout) != log+"/"+segmentlog.LiveName {
		t.Errorf("observe export %s: exit %d, stderr %q, header %q", log, code, stderr, headerFile(t, stdout))
	}
}
