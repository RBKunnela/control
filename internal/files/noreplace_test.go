//go:build linux || darwin

package files_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/guardana/control/internal/files"
)

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// TestARenameNoReplaceMovesANameToOneAbsent: a directory renamed to a name
// nothing holds is there, with what it held, and its old name is gone.
func TestARenameNoReplaceMovesANameToOneAbsent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".tmp", "f"), []byte("held"), 0o600)
	if err := files.RenameNoReplaceIn(openRoot(t, dir), ".tmp", "to"); err != nil {
		t.Fatalf("a rename to an absent name: %v", err)
	}
	if got := entries(t, dir); !slices.Equal(got, []string{"to"}) {
		t.Errorf("the directory holds %v, want only to", got)
	}
	if got := readBody(t, filepath.Join(dir, "to", "f")); got != "held" {
		t.Errorf("the renamed directory's file holds %q", got)
	}
}

// TestARenameNoReplaceLeavesWhatStandsAtTheName: an empty directory, a
// directory holding a file, and a file standing at the name each refuse the
// rename with ErrExists, and both names stay as they were.
func TestARenameNoReplaceLeavesWhatStandsAtTheName(t *testing.T) {
	for name, put := range map[string]func(t *testing.T, path string){
		"an empty directory": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"a directory holding a file": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(path, "other"), nil, 0o600)
		},
		"a file": func(t *testing.T, path string) { writeFile(t, path, []byte("other"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, ".tmp"), 0o700); err != nil {
				t.Fatal(err)
			}
			put(t, filepath.Join(dir, "to"))
			before, from := lstat(t, filepath.Join(dir, "to")), lstat(t, filepath.Join(dir, ".tmp"))
			err := files.RenameNoReplaceIn(openRoot(t, dir), ".tmp", "to")
			if !errors.Is(err, files.ErrExists) {
				t.Errorf("a rename onto %s = %v, want ErrExists", name, err)
			}
			if after := lstat(t, filepath.Join(dir, "to")); !os.SameFile(before, after) {
				t.Errorf("%s at the name was replaced", name)
			}
			if after := lstat(t, filepath.Join(dir, ".tmp")); !os.SameFile(from, after) {
				t.Error("the renamed entry left its name")
			}
		})
	}
}

// TestARenameNoReplaceTakesOneNameEach: a path of two names, "..", or an
// empty name is refused before anything is renamed.
func TestARenameNoReplaceTakesOneNameEach(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "from"), nil, 0o600)
	root := openRoot(t, dir)
	for _, pair := range [][2]string{{"from", "a/b"}, {"from", ".."}, {"", "to"}, {"from", ""}} {
		if err := files.RenameNoReplaceIn(root, pair[0], pair[1]); !errors.Is(err, files.ErrNotOneName) {
			t.Errorf("a rename of %q to %q = %v, want ErrNotOneName", pair[0], pair[1], err)
		}
	}
	if got := entries(t, dir); !slices.Equal(got, []string{"from"}) {
		t.Errorf("the directory holds %v, want only from", got)
	}
}

// TestARenameNoReplaceWhoseDirectoryDoesNotCloseSaysItRenamed: a rename that
// took the name and then failed to close the directory it ran in answers
// ErrRenamedNotClosed, never ErrExists, and the entry is under its new name.
func TestARenameNoReplaceWhoseDirectoryDoesNotCloseSaysItRenamed(t *testing.T) {
	files.CloseRenamed(t, func(d *os.File) error { return errors.Join(d.Close(), errors.New("the close is refused")) })
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "from"), nil, 0o600)
	err := files.RenameNoReplaceIn(openRoot(t, dir), "from", "to")
	if !errors.Is(err, files.ErrRenamedNotClosed) || errors.Is(err, files.ErrExists) {
		t.Errorf("a rename whose directory did not close = %v, want ErrRenamedNotClosed", err)
	}
	if got := entries(t, dir); !slices.Equal(got, []string{"to"}) {
		t.Errorf("the directory holds %v, want only to", got)
	}
}
