//go:build unix

package segmentlog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// chdirPast makes <base>/b/link the working directory as a shell's cd does:
// the kernel's is a/log, the link's target, and PWD names b/link, so "../log"
// reaches a/log by the kernel while a writer given it names b/log.
func chdirPast(t *testing.T, past string) {
	t.Helper()
	logical := strings.TrimSuffix(past, "/../log")
	t.Chdir(logical)
	t.Setenv("PWD", logical)
}

// TestARelativeReaderPastALinkReadsTheDirectoryItsTextNames: with the
// working directory entered through b/link, a reader given "../log" reads
// b/log, the directory a writer given that path opens, and names it by its
// absolute path, never a/log, which the kernel reaches.
func TestARelativeReaderPastALinkReadsTheDirectoryItsTextNames(t *testing.T) {
	past, _, b := twoLogsPastALink(t)
	chdirPast(t, past)
	v := inspectAny(t, "../log")
	if m := v.Manifest(); m.LogID != "log-b" || m.Project != "p1" {
		t.Fatalf("Inspect of ../log past b/link reads log %q of project %q, want log-b of p1", m.LogID, m.Project)
	}
	if err := os.Remove(filepath.Join(b, ManifestName)); err != nil {
		t.Fatal(err)
	}
	_, err := Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: "../log", AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: 1 << 10}})
	if want := b + " holds no " + ManifestName; !errors.Is(err, ErrManifest) || !strings.Contains(err.Error(), want) {
		t.Errorf("Inspect of ../log with b/log's manifest gone = %v, want ErrManifest naming %q", err, want)
	}
}

// TestARelativePrunePastALinkWritesNothingInAnotherDirectory: with the
// working directory entered through b/link and b/log absent, Prune of
// "../log" is refused before it makes b/log, and a/log, which the kernel
// reaches, keeps its segment.
func TestARelativePrunePastALinkWritesNothingInAnotherDirectory(t *testing.T) {
	past, a, b := twoLogsPastALink(t)
	cfg := config(a, 1, 1<<20)
	cfg.LogID, cfg.LogKind, cfg.Project = "log-a", "notes", "p2"
	w, err := openKind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, w, "a second line")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(b); err != nil {
		t.Fatal(err)
	}
	chdirPast(t, past)
	if p, err := Prune("../log", 1, 1<<10, clockAt(1_800_000_100)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Prune of ../log past b/link with no b/log = %+v, %v; want the missing directory refused", p.After, err)
	}
	if _, err := os.Lstat(b); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("b/log after the refused prune: %v, want it absent", err)
	}
	if got := inspectAny(t, a).Manifest().Segments; len(got) != 1 || got[0].State != recordlog.StateSealed {
		t.Errorf("a/log after a prune of ../log names %+v, want its segment 1 sealed", got)
	}
}

// TestDirOfIsTheAbsolutePathOfTheText: DirOf refuses no directory, and gives
// a relative path joined to the working directory as PWD names it, cleaned.
func TestDirOfIsTheAbsolutePathOfTheText(t *testing.T) {
	if dir, err := DirOf(""); !errors.Is(err, ErrConfig) {
		t.Errorf(`DirOf("") = %q, %v; want ErrConfig`, dir, err)
	}
	past, _, b := twoLogsPastALink(t)
	chdirPast(t, past)
	for _, given := range []string{"../log", "./../log/", past} {
		if dir, err := DirOf(given); err != nil || dir != b {
			t.Errorf("DirOf(%q) past b/link = %q, %v; want %q", given, dir, err, b)
		}
	}
}

// TestHoldsSegmentOfARelativePathPastALink: with the working directory
// entered through b/link, HoldsSegment of "../log" asks b/log, which holds
// a segment, never a/log, which the kernel reaches and which holds none;
// an empty path names no directory.
func TestHoldsSegmentOfARelativePathPastALink(t *testing.T) {
	past, a, b := twoLogsPastALink(t)
	for _, name := range []string{ManifestName, LiveName} {
		if err := os.Remove(filepath.Join(a, name)); err != nil {
			t.Fatal(err)
		}
	}
	chdirPast(t, past)
	if held, err := HoldsSegment("../log"); err != nil || !held {
		t.Errorf("HoldsSegment of ../log past b/link = %v, %v; want b/log's live segment found", held, err)
	}
	if err := os.Remove(filepath.Join(b, LiveName)); err != nil {
		t.Fatal(err)
	}
	if held, err := HoldsSegment("../log"); err != nil || held {
		t.Errorf("HoldsSegment of ../log past b/link with b/log's live segment gone = %v, %v; want none", held, err)
	}
	if held, err := HoldsSegment(""); !errors.Is(err, ErrConfig) {
		t.Errorf(`HoldsSegment("") = %v, %v; want ErrConfig`, held, err)
	}
}
