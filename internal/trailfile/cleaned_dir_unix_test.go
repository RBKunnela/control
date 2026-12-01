//go:build unix

package trailfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// TestATrailPastALinkReadsTheDirectoryItsTextNames: a trail log in a/log
// whose live segment ends in a partial line no writer holds, named
// <base>/b/link/../log while b/log, which the text cleans to, holds only an
// empty manifest, is neither read nor exported: b/log's manifest is refused.
func TestATrailPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	base := trailPastLink(t)
	mustMkdir(t, filepath.Join(base, "b", "log"))
	writeFile(t, filepath.Join(base, "b", "log", segmentlog.ManifestName), "")
	past := base + "/b/link/../log"
	if rep, err := ReadPath(past, DefaultMaxLines); !errors.Is(err, segmentlog.ErrManifest) {
		t.Errorf("ReadPath past b/link = %+v, %v; want b/log's empty manifest refused", rep, err)
	}
	var out bytes.Buffer
	if tr, err := ExportPath(past, Query{Limit: 10}, &out); !errors.Is(err, segmentlog.ErrManifest) || out.Len() != 0 {
		t.Errorf("ExportPath past b/link = %+v, %v, %d bytes written; want b/log's empty manifest refused and nothing", tr, err, out.Len())
	}
}

// TestATrailPastADanglingLinkReadsTheLogItsTextNames: with a/log gone, so
// the kernel reaches nothing by <base>/b/link/../log, and b/log a trail log
// of one event, the path is read and exported as that log.
func TestATrailPastADanglingLinkReadsTheLogItsTextNames(t *testing.T) {
	base := trailPastLink(t)
	if err := os.RemoveAll(filepath.Join(base, "a", "log")); err != nil {
		t.Fatal(err)
	}
	l := openTestLog(t, logConfig(filepath.Join(base, "b", "log")))
	appendTo(t, l, event(7))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	past := base + "/b/link/../log"
	rep, err := ReadPath(past, DefaultMaxLines)
	if err != nil || rep.Lines != 1 || len(rep.Trails) != 1 || rep.Trails[0].RequestID != "r7" {
		t.Errorf("ReadPath past a dangling b/link = %+v, %v; want b/log's one event of r7", rep, err)
	}
	var out bytes.Buffer
	if tr, err := ExportPath(past, Query{Limit: 10}, &out); err != nil || !bytes.Contains(out.Bytes(), []byte(`"requestId":"r7"`)) {
		t.Errorf("ExportPath past a dangling b/link = %+v, %v\n%s\nwant b/log's event of r7", tr, err, out.String())
	}
}

// trailPastLink is a directory holding a/log, a trail log whose live segment
// ends in partialTail, the directory b, and b/link naming a/log, so
// <base>/b/link/../log reaches a/log by the kernel while its text, cleaned,
// names b/log.
func trailPastLink(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{"a", "b"} {
		mustMkdir(t, filepath.Join(base, d))
	}
	log := filepath.Join(base, "a", "log")
	l := openTestLog(t, logConfig(log))
	appendTo(t, l, event(1))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	appendLive(t, log, partialTail)
	if err := os.Symlink(log, filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	return base
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}
