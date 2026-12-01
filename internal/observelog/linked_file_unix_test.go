//go:build unix

package observelog

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// linkedBase is a directory, its links resolved, holding a/log and b, with
// b/link naming a/log: <base>/b/link/../log/ reaches a/log, while the same
// text, cleaned, names <base>/b/log.
func linkedBase(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	mustDo(t, err)
	for _, d := range []string{"a", filepath.Join("a", "log"), "b"} {
		mustDo(t, os.Mkdir(filepath.Join(base, d), 0o700))
	}
	mustDo(t, os.Symlink(filepath.Join(base, "a", "log"), filepath.Join(base, "b", "link")))
	return base
}

// pastLink is name in <base>/b/link/../log, spelled so that nothing cleans
// the text before the kernel follows the link.
func pastLink(base, name string) string { return base + "/b/link/../log/" + name }

// wantDamaged fails unless an export of path was refused as ErrDamaged
// saying why, with nothing written.
func wantDamaged(t *testing.T, what, path, why string) {
	t.Helper()
	var out bytes.Buffer
	tr, err := ExportPath(path, Query{Limit: 10}, &out)
	if !errors.Is(err, ErrDamaged) || !strings.Contains(fmt.Sprint(err), why) || out.Len() != 0 {
		t.Errorf("ExportPath of %s = %+v, %v, %d bytes written; want ErrDamaged saying %q and nothing", what, tr, err, out.Len(), why)
	}
}

// TestASegmentPastALinkIsJudgedByTheDirectoryItIsIn: b/link/../log/ cleans
// to b/log, absent or empty, while the kernel follows the link to the log in
// a/log, so a segment named that way is refused naming a/log, the live one
// holding a report of another project after one of the log's own and the
// sealed one alike.
func TestASegmentPastALinkIsJudgedByTheDirectoryItIsIn(t *testing.T) {
	other := report("2026-10-04T10:07:00Z")
	other.ProjectId = "project-b"
	for _, emptyB := range []bool{false, true} {
		base := linkedBase(t)
		log := filepath.Join(base, "a", "log")
		handSealed(t, log, string(importReportLine(t, report("2026-10-04T10:05:00Z"))),
			string(importReportLine(t, report("2026-10-04T10:06:00Z")))+string(importReportLine(t, other)))
		if emptyB {
			mustDo(t, os.Mkdir(filepath.Join(base, "b", "log"), 0o700))
		}
		for _, name := range []string{segmentlog.LiveName, "segment-00000001.jsonl"} {
			wantSegmentFile(t, fmt.Sprintf("%s past b/link, an empty b/log %v", name, emptyB), pastLink(base, name), log)
		}
	}
}

// TestAFilePastALinkBesideOrphansOrBothFormsIsDamage: the directory the
// kernel reaches is judged as the one the text names is: a segment no
// manifest names, or the single file beside a log of segments, is damage.
func TestAFilePastALinkBesideOrphansOrBothFormsIsDamage(t *testing.T) {
	line := string(importReportLine(t, report("2026-10-04T10:05:00Z")))
	orphans := linkedBase(t)
	writeFile(t, livePath(filepath.Join(orphans, "a", "log")), line)
	writeFile(t, filepath.Join(orphans, "a", "log", "copy.jsonl"), line)
	wantDamaged(t, "a file past b/link beside an orphan segment", pastLink(orphans, "copy.jsonl"), "no manifest names them")

	both := linkedBase(t)
	l := openLog(t, filepath.Join(both, "a", "log"))
	write(t, l, report("2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	writeFile(t, filepath.Join(both, "a", "log", FileName), line)
	wantDamaged(t, "the single file past b/link beside a log of segments", pastLink(both, FileName), "holds the single-file log and a log of segments")
}

// TestAFilePastALinkIsJudgedByTheDirectoryItsPathNames: the kernel reaches
// a file alone in a/log, but its path names b/log, a log of segments, so it
// is refused naming b/log.
func TestAFilePastALinkIsJudgedByTheDirectoryItsPathNames(t *testing.T) {
	base := linkedBase(t)
	writeFile(t, filepath.Join(base, "a", "log", "copy.jsonl"), string(singleWrite(t)))
	named := filepath.Join(base, "b", "log")
	mustDo(t, os.Mkdir(named, 0o700))
	mustDo(t, openLogAndClose(named))
	wantSegmentFile(t, "a file past b/link whose path names a log", pastLink(base, "copy.jsonl"), named)
}

// TestTheSingleFileAloneIsExportedThroughALink: the single file alone in
// its directory is exported by its own path, through a link to that
// directory, and past b/link when b/log does not exist.
func TestTheSingleFileAloneIsExportedThroughALink(t *testing.T) {
	base := linkedBase(t)
	log := filepath.Join(base, "a", "log")
	writeFile(t, filepath.Join(log, FileName), string(singleWrite(t)))
	mustDo(t, os.Symlink(log, filepath.Join(base, "c")))
	for _, path := range []string{filepath.Join(log, FileName), filepath.Join(base, "c", FileName), pastLink(base, FileName)} {
		exportsTheSingleFile(t, path)
	}
}

// singleWrite is a log of one write of one observation, as a writer leaves
// it.
func singleWrite(t *testing.T) []byte {
	t.Helper()
	made := logDir(t)
	write(t, openLog(t, made), report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	return contents(t, livePath(made))
}

// TestAFileThePathNoLongerNamesIsRefused: what was opened is held to the
// file the path names once its links are resolved, so a file put at the
// name after the open is never judged in place of the one exported.
func TestAFileThePathNoLongerNamesIsRefused(t *testing.T) {
	dir := logDir(t)
	opened, now := filepath.Join(dir, "opened.jsonl"), filepath.Join(dir, "now.jsonl")
	writeFile(t, opened, "")
	writeFile(t, now, "")
	info, err := os.Stat(opened)
	mustDo(t, err)
	if err := judgeOpened(now, info); err == nil || !strings.Contains(err.Error(), "named another file once opened") {
		t.Errorf("judgeOpened of a path naming another file than the one opened = %v, want a refusal", err)
	}
	if err := judgeOpened(opened, info); err != nil {
		t.Errorf("judgeOpened of the file opened, alone in its directory = %v", err)
	}
}
