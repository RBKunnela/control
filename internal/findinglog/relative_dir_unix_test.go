//go:build unix

package findinglog

import (
	"bytes"
	"errors"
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

// TestNoDirectoryIsRefused: an empty path names no directory to a reader or
// an export, as to a writer, and reads nothing of the working directory.
func TestNoDirectoryIsRefused(t *testing.T) {
	base := linkedBase(t)
	l := openLog(t, filepath.Join(base, "a", "log"))
	write(t, l, finding(idA, confirmed, "repeated_denial"))
	mustDo(t, l.Close())
	t.Chdir(filepath.Join(base, "a", "log"))
	for name, read := range map[string]func(string) (Committed, error){"ReadDir": ReadDir, "ReadLog": ReadLog} {
		if c, err := read(""); !errors.Is(err, recordlog.ErrConfig) {
			t.Errorf(`%s("") = %d records, %v; want ErrConfig`, name, len(c.Records), err)
		}
	}
	for name, export := range exports {
		var out bytes.Buffer
		if tr, err := export("", &out); !errors.Is(err, recordlog.ErrConfig) || out.Len() != 0 {
			t.Errorf(`%s("") = %+v, %v, %d bytes written; want ErrConfig and nothing`, name, tr, err, out.Len())
		}
	}
}

// TestAMissingRelativeDirectoryIsNamedAbsolute: a read of a relative path
// naming no directory is ErrNoLog naming the directory by its absolute path.
func TestAMissingRelativeDirectoryIsNamedAbsolute(t *testing.T) {
	base := linkedBase(t)
	t.Chdir(base)
	t.Setenv("PWD", base)
	if _, err := ReadDir("b/absent"); !errors.Is(err, ErrNoLog) || !strings.Contains(err.Error(), strconv.Quote(filepath.Join(base, "b", "absent"))) {
		t.Errorf("ReadDir of b/absent = %v, want ErrNoLog naming its absolute path", err)
	}
}
