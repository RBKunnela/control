//go:build unix

package observelog

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// chdirLink makes <base>/b/link the working directory as a shell's cd does:
// the kernel's is a/log, the link's target, and PWD names b/link, so "../log"
// reaches a/log by the kernel while a writer given it names b/log.
func chdirLink(t *testing.T, base string) {
	t.Helper()
	logical := filepath.Join(base, "b", "link")
	t.Chdir(logical)
	t.Setenv("PWD", logical)
}

// TestARelativeReadPastALinkReadsTheDirectoryItsTextNames: with the working
// directory entered through b/link, a read and an export of "../log" refuse
// b/log's empty manifest and write nothing of a/log, which the kernel
// reaches and which reads as a log.
func TestARelativeReadPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	base := plantedPastLink(t)
	chdirLink(t, base)
	for name, read := range map[string]func(string) (Committed, error){"ReadDir": ReadDir, "ReadLog": ReadLog} {
		if c, err := read("../log"); !errors.Is(err, segmentlog.ErrManifest) {
			t.Errorf("%s of ../log past b/link = %d records, %v; want b/log's empty manifest refused", name, len(c.Records), err)
		}
	}
	for name, export := range exports {
		var out bytes.Buffer
		if tr, err := export("../log", &out); !errors.Is(err, segmentlog.ErrManifest) || out.Len() != 0 {
			t.Errorf("%s of ../log past b/link = %+v, %v, %d bytes written; want b/log's empty manifest refused and nothing", name, tr, err, out.Len())
		}
	}
}

// TestARelativeExportNamesTheAbsoluteDirectory: an export of a log given by
// a relative path names its live segment, in the header, by the absolute
// path of the directory read, and a read of a missing one names it so.
func TestARelativeExportNamesTheAbsoluteDirectory(t *testing.T) {
	base := linkedBase(t)
	l := openLog(t, filepath.Join(base, "b", "log"))
	write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	t.Chdir(base)
	t.Setenv("PWD", base)
	for name, export := range exports {
		var out bytes.Buffer
		if _, err := export("b/log", &out); err != nil {
			t.Fatalf("%s of b/log: %v", name, err)
		}
		if got, want := headerFile(t, out.Bytes()), filepath.Join(base, "b", "log", segmentlog.LiveName); got != want {
			t.Errorf("%s of b/log: the header names %q, want %q", name, got, want)
		}
	}
	if _, err := ReadDir("b/absent"); !errors.Is(err, ErrNoLog) || !strings.Contains(err.Error(), strconv.Quote(filepath.Join(base, "b", "absent"))) {
		t.Errorf("ReadDir of b/absent = %v, want ErrNoLog naming its absolute path", err)
	}
}

// TestNoDirectoryIsRefused: an empty path names no directory to a reader or
// an export, as to a writer, and reads nothing of the working directory.
func TestNoDirectoryIsRefused(t *testing.T) {
	base := linkedBase(t)
	l := openLog(t, filepath.Join(base, "a", "log"))
	write(t, l, report("2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	t.Chdir(filepath.Join(base, "a", "log"))
	if c, err := ReadDir(""); !errors.Is(err, recordlog.ErrConfig) {
		t.Errorf(`ReadDir("") = %d records, %v; want ErrConfig`, len(c.Records), err)
	}
	for name, export := range exports {
		var out bytes.Buffer
		if tr, err := export("", &out); !errors.Is(err, recordlog.ErrConfig) || out.Len() != 0 {
			t.Errorf(`%s("") = %+v, %v, %d bytes written; want ErrConfig and nothing`, name, tr, err, out.Len())
		}
	}
}

// TestARelativePathPastALinkToAFileIsTheDirectoryItsTextNames: with the
// working directory entered through b/link, which leads to a/x, and a/log a
// file, an export of "../log" exports b/log, the log directory its text
// names, never the file the kernel reaches.
func TestARelativePathPastALinkToAFileIsTheDirectoryItsTextNames(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	mustDo(t, err)
	for _, d := range []string{"a", filepath.Join("a", "x"), "b"} {
		mustDo(t, os.Mkdir(filepath.Join(base, d), 0o700))
	}
	writeFile(t, filepath.Join(base, "a", "log"), "")
	mustDo(t, os.Symlink(filepath.Join(base, "a", "x"), filepath.Join(base, "b", "link")))
	l := openLog(t, filepath.Join(base, "b", "log"))
	write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	chdirLink(t, base)
	var out bytes.Buffer
	if tr, err := ExportPath("../log", Query{Limit: 10}, &out); err != nil || tr.Counts["observation"] != 1 {
		t.Fatalf("ExportPath of ../log = %+v, %v; want b/log's one observation", tr, err)
	}
	if got, want := headerFile(t, out.Bytes()), filepath.Join(base, "b", "log", segmentlog.LiveName); got != want {
		t.Errorf("ExportPath of ../log: the header names %q, want %q", got, want)
	}
}
