//go:build unix

package runs_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/guardana/control/internal/runs"
)

// TestASignedArchiveReadsAsASignedLayoutNoPlaneOpens: the archive of a signed
// layout holds records/ alone, with records/'s marker and the pruned records
// byte for byte; the operator's reader lists them as it lists the live
// layout, and neither kind of plane opens it.
func TestASignedArchiveReadsAsASignedLayoutNoPlaneOpens(t *testing.T) {
	dir, a := newSigned(t)
	rec, _ := openSignedRoot(t, a, "alice")
	child, _, err := a.OpenSigned(t.Context(), runs.OpenRequest{Who: alice, Parent: rec.ID, TTL: time.Minute, Now: opened}, testSigner("alice"), alicesJudge)
	if err != nil {
		t.Fatal(err)
	}
	kept := []string{rec.ID + ".run.json", child.ID + ".run.json", "runs.meta"}
	before := readAll(t, filepath.Join(dir, "records"), kept)
	archive := filepath.Join(t.TempDir(), "archive")
	cut := opened.Add(2 * time.Hour)
	if got, err := a.Prune(t.Context(), runs.PruneRequest{ExpiredBefore: cut, Archive: archive, Now: cut}); err != nil || got.Runs != 2 {
		t.Fatalf("Prune = %+v, %v; want the tree of 2 runs", got, err)
	}
	expectRecordsAlone(t, archive, kept, before)
	r, err := runs.OpenAdmin(t.Context(), archive)
	if err != nil {
		t.Fatalf("the archive does not open as the live layout does: %v", err)
	}
	defer func() { _ = r.Close() }()
	l, err := r.List(t.Context(), 10)
	want := []string{rec.ID, child.ID}
	slices.Sort(want)
	if err != nil || !r.Signed() || !slices.Equal(listedIDs(l), want) {
		t.Errorf("the archive lists %v (signed %v), %v; want %v", listedIDs(l), r.Signed(), err, want)
	}
	if _, err := runs.OpenSignedPlane(archive, ownedHere); !errors.Is(err, runs.ErrLayout) {
		t.Errorf("a signed plane on the archive = %v, want ErrLayout", err)
	}
	if _, err := runs.OpenPlane(archive); !errors.Is(err, runs.ErrLayout) {
		t.Errorf("a plane on the archive = %v, want ErrLayout", err)
	}
}

// expectRecordsAlone holds archive to records/ alone, both of its owner's
// alone, records/ holding exactly before's names with their bytes.
func expectRecordsAlone(t *testing.T, archive string, names []string, before map[string][]byte) {
	t.Helper()
	if got := namesIn(t, archive); !slices.Equal(got, []string{"records"}) {
		t.Errorf("the archive holds %v, want records/ alone", got)
	}
	archived := filepath.Join(archive, "records")
	names = slices.Sorted(slices.Values(names))
	if got := namesIn(t, archived); !slices.Equal(got, names) {
		t.Errorf("the archive's records/ holds %v, want %v", got, names)
	}
	if after := readAll(t, archived, names); !mapsEqual(after, before) {
		t.Error("the archive's records/ differs from the records pruned")
	}
	for _, path := range []string{archive, archived} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v; want mode 0700", path, info, err)
		}
	}
}

func listedIDs(l runs.Listing) []string {
	var ids []string
	for _, r := range l.Records {
		ids = append(ids, r.ID)
	}
	return ids
}

// TestASignedPruneRefusesAnArchiveUnderTheLayout: an archive whose path
// reaches anywhere under the layout's directory, however it is spelled, is
// refused by name before anything is made or removed, and the plane still
// starts.
func TestASignedPruneRefusesAnArchiveUnderTheLayout(t *testing.T) {
	dir, a := newSigned(t)
	rec, _ := openSignedRoot(t, a, "alice")
	links := t.TempDir()
	toState, toTop := filepath.Join(links, "state"), filepath.Join(links, "top")
	if err := errors.Join(os.Symlink(filepath.Join(dir, "state"), toState), os.Symlink(dir, toTop)); err != nil {
		t.Fatal(err)
	}
	cut := opened.Add(2 * time.Hour)
	for name, archive := range map[string]string{
		"in state/":                   filepath.Join(dir, "state", "archive"),
		"deep in records/":            filepath.Join(dir, "records", "x", "y"),
		"through a linked parent":     filepath.Join(toState, "archive"),
		"through a linked top":        filepath.Join(toTop, "state", "archive"),
		"through a link and then ..":  toState + "/../state/archive",
		"beside records/ past a link": toState + "/../archive",
		"the layout itself":           dir,
	} {
		_, err := a.Prune(t.Context(), runs.PruneRequest{ExpiredBefore: cut, Archive: archive, Now: cut})
		want := fmt.Sprintf("%q is under the runs directory %q", archive, dir)
		if !errors.Is(err, runs.ErrArchive) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Prune = %v, want ErrArchive saying %s", name, err, want)
		}
	}
	long := longestPath(t, filepath.Join(dir, "state"))
	if _, err := a.Prune(t.Context(), runs.PruneRequest{ExpiredBefore: cut, Archive: long, Now: cut}); !errors.Is(err, runs.ErrArchive) {
		t.Errorf("an archive in state/ at the kernel's path bound: Prune = %v, want ErrArchive", err)
	}
	if names := namesIn(t, filepath.Join(dir, "state")); len(names) != 0 {
		t.Errorf("state/ holds %v after the refusals, want nothing", names)
	}
	if _, err := os.Lstat(recordPath(dir, rec.ID)); err != nil {
		t.Errorf("a refused prune removed the record: %v", err)
	}
	signedPlane(t, dir, alicesJudge)
}

// TestAnArchiveWhosePlaceCannotBeJudgedIsRefused: a path the kernel makes
// a directory at, but whose walk up passes the kernel's path bound, is
// refused and not made, wherever it is.
func TestAnArchiveWhosePlaceCannotBeJudgedIsRefused(t *testing.T) {
	dir, a := newSigned(t)
	rec, _ := openSignedRoot(t, a, "alice")
	long := longestPath(t, t.TempDir())
	cut := opened.Add(2 * time.Hour)
	if _, err := a.Prune(t.Context(), runs.PruneRequest{ExpiredBefore: cut, Archive: long, Now: cut}); !errors.Is(err, runs.ErrArchive) || !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Errorf("Prune = %v, want ErrArchive for a path too long to judge", err)
	}
	if _, err := os.Lstat(long); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the refused archive: %v, want it not made", err)
	}
	if _, err := os.Lstat(recordPath(dir, rec.ID)); err != nil {
		t.Errorf("a refused prune removed the record: %v", err)
	}
}

// longestPath is the longest path below dir, spelled dir[/]/./.../a, that
// the kernel resolves, as the kernel answers: os.Stat says it does not exist
// rather than that it is too long. Its last element is one byte, so the walk
// up from its parent, by "/..", passes the bound at its first step.
func longestPath(t *testing.T, dir string) string {
	t.Helper()
	spell := func(n int) string {
		pad := (n - len(dir)) % 2
		return dir + strings.Repeat("/", pad) + strings.Repeat("/.", (n-len(dir)-2-pad)/2) + "/a"
	}
	fits := func(n int) bool {
		_, err := os.Stat(spell(n))
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENAMETOOLONG) {
			t.Fatalf("stat of a %d-byte path: %v", n, err)
		}
		return errors.Is(err, fs.ErrNotExist)
	}
	lo, hi := len(dir)+2, 1<<16
	if !fits(lo) || fits(hi) {
		t.Fatalf("no path bound between %d and %d bytes", lo, hi)
	}
	for hi-lo > 1 {
		if mid := (lo + hi) / 2; fits(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return spell(lo)
}
