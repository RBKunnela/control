//go:build unix

package trailfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// TestARelativeTrailPastALinkReadsTheLogItsTextNames: with the working
// directory entered through b/link, as a shell's cd leaves it (the kernel's
// is a/log, PWD names b/link), "../log" is read and exported as b/log, a
// trail log of one event whose header names it by its absolute path, never
// as a/log, which the kernel reaches.
func TestARelativeTrailPastALinkReadsTheLogItsTextNames(t *testing.T) {
	base := trailPastLink(t)
	b := filepath.Join(base, "b", "log")
	l := openTestLog(t, logConfig(b))
	appendTo(t, l, event(7))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	logical := filepath.Join(base, "b", "link")
	t.Chdir(logical)
	t.Setenv("PWD", logical)
	rep, err := ReadPath("../log", DefaultMaxLines)
	if err != nil || rep.Lines != 1 || len(rep.Trails) != 1 || rep.Trails[0].RequestID != "r7" || rep.Unread != 0 {
		t.Errorf("ReadPath of ../log past b/link = %+v, %v; want b/log's one event of r7", rep, err)
	}
	var out bytes.Buffer
	if tr, err := ExportPath("../log", Query{Limit: 10}, &out); err != nil || !bytes.Contains(out.Bytes(), []byte(`"requestId":"r7"`)) {
		t.Fatalf("ExportPath of ../log past b/link = %+v, %v\n%s\nwant b/log's event of r7", tr, err, out.String())
	}
	first, _, _ := bytes.Cut(out.Bytes(), []byte("\n"))
	var h struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal(first, &h); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(b, segmentlog.LiveName); h.File != want {
		t.Errorf("ExportPath of ../log past b/link: the header names %q, want %q", h.File, want)
	}
}

// TestNoTrailDirectoryIsRefused: an empty path names no trail to read or
// export, and reads nothing of the working directory, a trail log.
func TestNoTrailDirectoryIsRefused(t *testing.T) {
	base := trailPastLink(t)
	t.Chdir(filepath.Join(base, "a", "log"))
	if rep, err := ReadPath("", DefaultMaxLines); !errors.Is(err, recordlog.ErrConfig) {
		t.Errorf(`ReadPath("") = %+v, %v; want ErrConfig`, rep, err)
	}
	var out bytes.Buffer
	if tr, err := ExportPath("", Query{Limit: 10}, &out); !errors.Is(err, recordlog.ErrConfig) || out.Len() != 0 {
		t.Errorf(`ExportPath("") = %+v, %v, %d bytes written; want ErrConfig and nothing`, tr, err, out.Len())
	}
}

// TestARelativePathPastALinkToAFileIsTheLogItsTextNames: with the working
// directory entered through b/link, which leads to a/x, and a/log a trail
// file, "../log" is read and exported as b/log, the trail log its text
// names, never as the file the kernel reaches.
func TestARelativePathPastALinkToAFileIsTheLogItsTextNames(t *testing.T) {
	base := t.TempDir()
	for _, d := range []string{"a", filepath.Join("a", "x"), "b"} {
		mustMkdir(t, filepath.Join(base, d))
	}
	writeFile(t, filepath.Join(base, "a", "log"), "")
	if err := os.Symlink(filepath.Join(base, "a", "x"), filepath.Join(base, "b", "link")); err != nil {
		t.Fatal(err)
	}
	l := openTestLog(t, logConfig(filepath.Join(base, "b", "log")))
	appendTo(t, l, event(7))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	logical := filepath.Join(base, "b", "link")
	t.Chdir(logical)
	t.Setenv("PWD", logical)
	if rep, err := ReadPath("../log", DefaultMaxLines); err != nil || !rep.Log || len(rep.Trails) != 1 || rep.Trails[0].RequestID != "r7" {
		t.Errorf("ReadPath of ../log = %+v, %v; want b/log's one event of r7", rep, err)
	}
	var out bytes.Buffer
	if tr, err := ExportPath("../log", Query{Limit: 10}, &out); err != nil || !bytes.Contains(out.Bytes(), []byte(`"requestId":"r7"`)) {
		t.Errorf("ExportPath of ../log = %+v, %v\n%s\nwant b/log's event of r7", tr, err, out.String())
	}
}
