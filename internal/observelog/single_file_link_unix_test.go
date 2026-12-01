//go:build unix

package observelog

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// singleBody is the single-file log a writer refuses, which it never reads.
const singleBody = "{\"observation\":{}}\n"

// singleFilePastLink makes <base>/a/x, <base>/b and the link b/link naming
// a/x, and the single-file log in <holder>/log, then enters b/link as a
// shell's cd does: "../log" reaches a/log by the kernel while its text names
// b/log.
func singleFilePastLink(t *testing.T, holder string) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	mustDo(t, err)
	for _, d := range []string{"a", filepath.Join("a", "x"), "b", filepath.Join(holder, "log")} {
		mustDo(t, os.Mkdir(filepath.Join(base, d), 0o700))
	}
	writeFile(t, filepath.Join(base, holder, "log", FileName), singleBody)
	mustDo(t, os.Symlink(filepath.Join(base, "a", "x"), filepath.Join(base, "b", "link")))
	chdirLink(t, base)
	return base
}

// holdsSingleFileAlone fails unless dir holds the single-file log alone,
// byte for byte as it was made.
func holdsSingleFileAlone(t *testing.T, what, dir string) {
	t.Helper()
	names, err := os.ReadDir(dir)
	if err != nil || len(names) != 1 || names[0].Name() != FileName {
		t.Errorf("%s: %s holds %v, %v; want %s alone", what, dir, names, err, FileName)
	}
	if b, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || string(b) != singleBody { //nolint:gosec // G304: the test's own file
		t.Errorf("%s: the single file is %q, %v; want it unchanged", what, b, err)
	}
}

// TestAWriterPastALinkRefusesTheSingleFileItsTextNames: with b/log holding
// the single-file log and the working directory entered through b/link,
// which leads to a/x, a writer given "../log" or <base>/b/link/../log is
// refused as ErrSingleFile naming b/log by its absolute path, as one given
// b/log first is, and leaves b/log as it was, making no a/log.
func TestAWriterPastALinkRefusesTheSingleFileItsTextNames(t *testing.T) {
	base := singleFilePastLink(t, "b")
	b := filepath.Join(base, "b", "log")
	for _, dir := range []string{b, "../log", base + "/b/link/../log"} {
		err := openLogAndClose(dir)
		if !errors.Is(err, ErrSingleFile) || !strings.Contains(err.Error(), strconv.Quote(b)) {
			t.Errorf("Open of %s = %v; want ErrSingleFile naming %q", dir, err, b)
		}
		holdsSingleFileAlone(t, "Open of "+dir, b)
	}
	if _, err := os.Lstat(filepath.Join(base, "a", "log")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a/log after the refusals: %v, want it absent", err)
	}
}

// TestAWriterPastALinkWritesTheDirectoryItsTextNames: with a/log holding
// the single-file log, b/log absent and the working directory entered
// through b/link, a writer given "../log" or <base>/b/link/../log makes
// b/log a log of segments and writes there, never refused for the file in
// a/log, which the kernel reaches and which is left as it was.
func TestAWriterPastALinkWritesTheDirectoryItsTextNames(t *testing.T) {
	for _, past := range []func(base string) string{
		func(string) string { return "../log" },
		func(base string) string { return base + "/b/link/../log" },
	} {
		base := singleFilePastLink(t, "a")
		dir := past(base)
		l, err := Open(cfg(dir))
		if err != nil {
			t.Fatalf("Open of %s with the single file in a/log = %v; want b/log made a log", dir, err)
		}
		write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
		mustDo(t, l.Close())
		if n := len(records(t, livePath(filepath.Join(base, "b", "log")))); n != 2 {
			t.Errorf("b/log after the write to %s holds %d records, want the observation and its report", dir, n)
		}
		if _, err := os.Lstat(filepath.Join(base, "b", "log", segmentlog.ManifestName)); err != nil {
			t.Errorf("b/log after the write to %s holds no manifest: %v", dir, err)
		}
		holdsSingleFileAlone(t, "the write to "+dir, filepath.Join(base, "a", "log"))
	}
}
