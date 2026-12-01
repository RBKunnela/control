//go:build unix

package observelog

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// wantSegmentFile fails unless an export of the file at path, a segment of
// the log in dir, was refused naming that directory, with nothing written.
func wantSegmentFile(t *testing.T, what, path, dir string) {
	t.Helper()
	var out bytes.Buffer
	tr, err := ExportPath(path, Query{Limit: 10}, &out)
	if !errors.Is(err, ErrSegmentFile) || !strings.Contains(fmt.Sprint(err), strconv.Quote(dir)) || out.Len() != 0 {
		t.Errorf("ExportPath of %s = %+v, %v, %d bytes written; want ErrSegmentFile naming %q and nothing", what, tr, err, out.Len(), dir)
	}
}

// TestASegmentFileIsExportedOnlyAsItsLog: a segment named on its own would
// be exported as a whole single-file log, counting no segment pruned before
// it and judged by no binding of the log, so it is refused naming the log's
// directory; the live one, holding a report of another project after one of
// the log's own, and a sealed one with a later live one alike.
func TestASegmentFileIsExportedOnlyAsItsLog(t *testing.T) {
	other := report("2026-10-04T10:06:00Z")
	other.ProjectId = "project-b"
	live := logDir(t)
	rawLive(t, live, string(importReportLine(t, report("2026-10-04T10:05:00Z")))+string(importReportLine(t, other)))
	wantSegmentFile(t, "the live segment", filepath.Join(live, segmentlog.LiveName), live)

	sealed := logDir(t)
	handSealed(t, sealed, string(importReportLine(t, report("2026-10-04T10:05:00Z"))),
		string(importReportLine(t, report("2026-10-04T10:06:00Z"))))
	wantSegmentFile(t, "a sealed segment", filepath.Join(sealed, "segment-00000001.jsonl"), sealed)
	wantSegmentFile(t, "the live segment after a sealed one", filepath.Join(sealed, segmentlog.LiveName), sealed)
}

// TestAFileBesideOrphanSegmentsIsDamage: a file whose directory holds a
// segment no manifest names is damage whatever its name, the segment itself
// included; a file of any name alone in its directory is exported.
func TestAFileBesideOrphanSegmentsIsDamage(t *testing.T) {
	dir := logDir(t)
	line := string(importReportLine(t, report("2026-10-04T10:05:00Z")))
	writeFile(t, livePath(dir), line)
	writeFile(t, filepath.Join(dir, "copy.jsonl"), line)
	for _, name := range []string{segmentlog.LiveName, "copy.jsonl"} {
		var out bytes.Buffer
		if _, err := ExportPath(filepath.Join(dir, name), Query{Limit: 10}, &out); !errors.Is(err, ErrDamaged) ||
			!strings.Contains(fmt.Sprint(err), "no manifest names them") || out.Len() != 0 {
			t.Errorf("ExportPath of %s beside an orphan segment = %v, %d bytes written; want ErrDamaged naming the segments", name, err, out.Len())
		}
	}
	made := logDir(t)
	write(t, openLog(t, made), report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	alone := filepath.Join(logDir(t), "copy.jsonl")
	writeFile(t, alone, string(contents(t, livePath(made))))
	exportsTheSingleFile(t, alone)
}

// TestAnotherSpellingOfTheSingleFileIsJudgedByItsDirectory: on a volume
// that folds case, Observations.jsonl is the single file, so beside a log of
// segments it is the damage of both forms in one directory, not a segment
// file nor a single file of its own.
func TestAnotherSpellingOfTheSingleFileIsJudgedByItsDirectory(t *testing.T) {
	dir := logDir(t)
	mustDo(t, openLogAndClose(dir))
	spelled := filepath.Join(dir, "Observations.jsonl")
	writeFile(t, spelled, string(singleWrite(t)))
	if _, err := os.Lstat(filepath.Join(dir, FileName)); errors.Is(err, fs.ErrNotExist) {
		t.Skip("the volume is case-sensitive, so Observations.jsonl is not another spelling of " + FileName)
	}
	wantDamaged(t, "Observations.jsonl beside a log of segments", spelled, "holds the single-file log and a log of segments")
}

// TestADirectoryHoldingBothFormsIsNotExported: a log of segments beside the
// single file is damage to an export of the directory, as it is to ReadDir.
func TestADirectoryHoldingBothFormsIsNotExported(t *testing.T) {
	dir := logDir(t)
	write(t, openLog(t, dir), report("2026-10-04T10:05:00Z"))
	writeFile(t, filepath.Join(dir, FileName), "")
	var out bytes.Buffer
	_, err := ExportPath(dir, Query{Limit: 10}, &out)
	if !errors.Is(err, ErrDamaged) || !strings.Contains(fmt.Sprint(err), "holds the single-file log and a log of segments") || out.Len() != 0 {
		t.Errorf("ExportPath of a directory holding both forms = %v, %d bytes written; want ErrDamaged naming both forms and nothing", err, out.Len())
	}
}

// TestADirectoryIsExportedOnlyAsALogOfSegments: a directory holding the
// single file alone is refused naming the file to export instead; one
// holding a segment no manifest names, beside the single file or not, is
// damage; and one holding neither form is no log.
func TestADirectoryIsExportedOnlyAsALogOfSegments(t *testing.T) {
	line := string(importReportLine(t, report("2026-10-04T10:05:00Z")))
	single := logDir(t)
	writeFile(t, filepath.Join(single, FileName), line)
	var out bytes.Buffer
	_, err := ExportPath(single, Query{Limit: 10}, &out)
	if !errors.Is(err, ErrSingleFileDir) || !strings.Contains(fmt.Sprint(err), strconv.Quote(filepath.Join(single, FileName))) || out.Len() != 0 {
		t.Errorf("ExportPath of the single file's directory = %v, %d bytes written; want ErrSingleFileDir naming the file and nothing", err, out.Len())
	}
	writeFile(t, livePath(single), line)
	wantDamaged(t, "a directory holding the single file and an orphan segment", single, "no manifest names them")
	orphans := logDir(t)
	writeFile(t, livePath(orphans), line)
	wantDamaged(t, "a directory holding an orphan segment", orphans, "no manifest names them")
	if _, err := ExportPath(logDir(t), Query{Limit: 10}, &out); !errors.Is(err, ErrNoLog) || out.Len() != 0 {
		t.Errorf("ExportPath of an empty directory = %v, %d bytes written; want ErrNoLog and nothing", err, out.Len())
	}
}

// TestADirectoryPastALinkIsJudgedByTheDirectoryItsTextNames:
// b/link/../log names b/log while the kernel reaches a/log, both logs of
// segments: the export is damage when b/log holds the single file beside its
// segments, and b/log's export when only a/log does.
func TestADirectoryPastALinkIsJudgedByTheDirectoryItsTextNames(t *testing.T) {
	base := linkedBase(t)
	for _, dir := range []string{filepath.Join(base, "a", "log"), filepath.Join(base, "b", "log")} {
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			mustDo(t, os.Mkdir(dir, 0o700))
		}
		l := openLog(t, dir)
		write(t, l, report("2026-10-04T10:05:00Z"))
		mustDo(t, l.Close())
	}
	writeFile(t, filepath.Join(base, "a", "log", FileName), "")
	var out bytes.Buffer
	if _, err := ExportPath(base+"/b/link/../log", Query{Limit: 10}, &out); err != nil || out.Len() == 0 {
		t.Errorf("ExportPath past b/link with a/log holding both forms = %v, %d bytes written; want b/log exported", err, out.Len())
	}
	writeFile(t, filepath.Join(base, "b", "log", FileName), "")
	wantDamaged(t, "a directory past b/link holding both forms", base+"/b/link/../log", "holds the single-file log and a log of segments")
}
