//go:build unix

package runs

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestTheLayoutAnArchiveMustLeaveIsEveryDirectoryOfIt: a signed layout's
// directory, records/ and state/ are each judged by their own identity, so a
// mount of one elsewhere, whose ".." leads away from the layout, is still
// the layout's.
func TestTheLayoutAnArchiveMustLeaveIsEveryDirectoryOfIt(t *testing.T) {
	dir := t.TempDir()
	a, err := InitSignedAdmin(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	name, got, err := a.d.layout()
	if err != nil || name != dir {
		t.Fatalf("layout = %q, %v; want %q", name, err, dir)
	}
	for _, sub := range []string{"", RecordsDir, StateDir} {
		want, err := os.Stat(filepath.Join(dir, sub))
		if err != nil {
			t.Fatal(err)
		}
		if !holds(got, want) {
			t.Errorf("the layout's directories leave out %q", sub)
		}
	}
	if len(got) != 3 {
		t.Errorf("the layout has %d directories, want 3", len(got))
	}
}

// TestADirectoryOfTheLayoutIsCaughtWhereverItIsReached: a path in a
// directory of the layout counts as under it although its ".." leads to a
// directory that is not, as it does through a mount; a path in another one
// does not.
func TestADirectoryOfTheLayoutIsCaughtWhereverItIsReached(t *testing.T) {
	top := t.TempDir()
	for _, sub := range []string{"mounted", "other"} {
		if err := os.Mkdir(filepath.Join(top, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mounted, err := os.Stat(filepath.Join(top, "mounted"))
	if err != nil {
		t.Fatal(err)
	}
	if under, err := beneath(filepath.Join(top, "mounted", "archive"), []fs.FileInfo{mounted}); err != nil || !under {
		t.Errorf("a path in a directory of the layout = %v, %v; want under it", under, err)
	}
	if under, err := beneath(filepath.Join(top, "other", "archive"), []fs.FileInfo{mounted}); err != nil || under {
		t.Errorf("a path in a sibling = %v, %v; want outside", under, err)
	}
}

func holds(dirs []fs.FileInfo, want fs.FileInfo) bool {
	for _, d := range dirs {
		if os.SameFile(d, want) {
			return true
		}
	}
	return false
}
