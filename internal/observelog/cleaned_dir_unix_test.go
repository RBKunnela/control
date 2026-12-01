//go:build unix

package observelog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/lineexport"
	"github.com/guardana/control/internal/segmentlog"
)

// partialLine is the bytes a writer left after the live segment's last
// newline before it went away.
const partialLine = `{"observat`

// plantedPastLink is linkedBase with a log of one write in a/log, its live
// segment ending in partialLine no writer holds, and b/log holding only an
// empty manifest, so <base>/b/link/../log reaches a/log by the kernel while
// its text, cleaned, names b/log.
func plantedPastLink(t *testing.T) string {
	t.Helper()
	base := linkedBase(t)
	log := filepath.Join(base, "a", "log")
	l := openLog(t, log)
	write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	appendTo(t, livePath(log), partialLine)
	planted := filepath.Join(base, "b", "log")
	mustDo(t, os.Mkdir(planted, 0o700))
	writeFile(t, filepath.Join(planted, segmentlog.ManifestName), "")
	return base
}

// exports are the two exports of a log's directory.
var exports = map[string]func(string, io.Writer) (lineexport.Trailer, error){
	"ExportPath": func(dir string, w io.Writer) (lineexport.Trailer, error) { return ExportPath(dir, Query{Limit: 10}, w) },
	"ExportLog":  func(dir string, w io.Writer) (lineexport.Trailer, error) { return ExportLog(dir, Query{Limit: 10}, w) },
}

// TestAnExportPastALinkReadsTheDirectoryItsTextNames: an export of
// <base>/b/link/../log reads b/log, the directory a writer given that path
// opens, so its empty manifest is refused and nothing of a/log, which the
// kernel reaches, is written.
func TestAnExportPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	base := plantedPastLink(t)
	for name, export := range exports {
		var out bytes.Buffer
		tr, err := export(base+"/b/link/../log", &out)
		if !errors.Is(err, segmentlog.ErrManifest) || out.Len() != 0 {
			t.Errorf("%s past b/link = %+v, %v, %d bytes written; want b/log's empty manifest refused and nothing", name, tr, err, out.Len())
		}
	}
}

// TestAnExportPastADanglingLinkReadsTheLogItsTextNames: with a/log gone, so
// the kernel reaches nothing by <base>/b/link/../log, and b/log a log of its
// own, both exports of the path read b/log: its header names b/log's live
// segment and it ends with no tail.
func TestAnExportPastADanglingLinkReadsTheLogItsTextNames(t *testing.T) {
	base := linkedBase(t)
	mustDo(t, os.Remove(filepath.Join(base, "a", "log")))
	l := openLog(t, filepath.Join(base, "b", "log"))
	write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	for name, export := range exports {
		var out bytes.Buffer
		tr, err := export(base+"/b/link/../log", &out)
		if err != nil || tr.TailBytes != 0 || tr.Counts[lineexport.Gap] != 0 {
			t.Fatalf("%s past a dangling b/link = %+v, %v; want b/log exported whole", name, tr, err)
		}
		if got, want := headerFile(t, out.Bytes()), base+"/b/log/"+segmentlog.LiveName; got != want {
			t.Errorf("%s past a dangling b/link: the header names %q, want %q", name, got, want)
		}
	}
}

// headerFile is the file the header, the first line of an export, names.
func headerFile(t *testing.T, export []byte) string {
	t.Helper()
	first, _, _ := bytes.Cut(export, []byte("\n"))
	var h struct {
		File string `json:"file"`
	}
	mustDo(t, json.Unmarshal(first, &h))
	return h.File
}

// TestAReadPastALinkReadsTheDirectoryItsTextNames: ReadDir and ReadLog of
// <base>/b/link/../log refuse b/log's empty manifest, though a/log, which
// the kernel reaches, reads as a log of one write and a partial line.
func TestAReadPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	base := plantedPastLink(t)
	for name, read := range map[string]func(string) (Committed, error){"ReadDir": ReadDir, "ReadLog": ReadLog} {
		if c, err := read(filepath.Join(base, "a", "log")); err != nil || len(c.Records) != 2 || !c.Unclosed {
			t.Errorf("%s of a/log = %d records, unclosed %v, %v; want 2 records, unclosed", name, len(c.Records), c.Unclosed, err)
		}
		if c, err := read(base + "/b/link/../log"); !errors.Is(err, segmentlog.ErrManifest) {
			t.Errorf("%s past b/link = %d records, %v; want b/log's empty manifest refused", name, len(c.Records), err)
		}
	}
}

// TestAReadPastALinkJudgesTheDirectoryItsTextNames: ReadDir of
// <base>/b/link/../log judges b/log, a manifest beside the single file, as
// damage, though a/log, which the kernel reaches, is a log of one form.
func TestAReadPastALinkJudgesTheDirectoryItsTextNames(t *testing.T) {
	base := plantedPastLink(t)
	writeFile(t, filepath.Join(base, "b", "log", FileName), "")
	c, err := ReadDir(base + "/b/link/../log")
	if !errors.Is(err, ErrDamaged) || !strings.Contains(fmt.Sprint(err), "holds the single-file log and a log of segments") {
		t.Errorf("ReadDir past b/link = %d records, %v; want ErrDamaged naming both forms", len(c.Records), err)
	}
}

// TestAMissingDirectoryHoldsNoLog: a directory that does not exist, one a
// dangling link names, and <base>/b/link/../log while b/log does not exist
// and a/log, which the kernel reaches, holds a log, hold no log to a reader
// or an export.
func TestAMissingDirectoryHoldsNoLog(t *testing.T) {
	base := linkedBase(t)
	l := openLog(t, filepath.Join(base, "a", "log"))
	write(t, l, report("2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	dangling := filepath.Join(base, "dangling")
	mustDo(t, os.Symlink(filepath.Join(base, "gone"), dangling))
	for _, dir := range []string{filepath.Join(base, "absent"), dangling, base + "/b/link/../log"} {
		if _, err := ReadDir(dir); !errors.Is(err, ErrNoLog) {
			t.Errorf("ReadDir of %s = %v, want ErrNoLog", dir, err)
		}
	}
	for name, export := range exports {
		var out bytes.Buffer
		if _, err := export(base+"/b/link/../log", &out); !errors.Is(err, ErrNoLog) || out.Len() != 0 {
			t.Errorf("%s past b/link with no b/log = %v, %d bytes written; want ErrNoLog and nothing", name, err, out.Len())
		}
	}
}
