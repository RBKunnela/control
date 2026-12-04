//go:build unix

package files_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/files"
)

// inDir is a 0644 file in a directory of mode dir, with its path.
func inDir(t *testing.T, dir os.FileMode) (string, string) {
	t.Helper()
	d := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) }) //nolint:gosec // G302: as t.TempDir leaves it
	path := filepath.Join(d, "proc.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: a log others may read and only its owner write
		t.Fatal(err)
	}
	return d, path
}

// A directory group or others may write lets them rename their own file over
// the name, so it is refused unless sticky; a sticky one, and one only its
// owner may write, are read.
func TestReadUnswappableJudgesTheDirectory(t *testing.T) {
	for _, c := range []struct {
		mode    os.FileMode
		refused bool
	}{
		{0o777, true},
		{0o720, true},
		{0o702, true},
		{0o777 | os.ModeSticky, false},
		{0o720 | os.ModeSticky, false},
		{0o755, false},
		{0o700, false},
	} {
		dir, path := inDir(t, c.mode)
		raw, err := files.ReadUnswappable(path, 1<<10, 0o022)
		if !c.refused {
			if err != nil || string(raw) != "{}\n" {
				t.Errorf("directory %v: %q, %v; want the file read", c.mode, raw, err)
			}
			continue
		}
		if !errors.Is(err, files.ErrSharedDir) || !strings.Contains(err.Error(), dir) || raw != nil {
			t.Errorf("directory %v: %q, %v; want ErrSharedDir naming %s", c.mode, raw, err, dir)
		}
	}
}

// Another writer's file renamed over the name of a file in a directory others
// may write is never read.
func TestReadUnswappableRefusesASwappableName(t *testing.T) {
	dir, path := inDir(t, 0o777)
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("{\"forged\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	if raw, err := files.ReadUnswappable(path, 1<<10, 0o022); !errors.Is(err, files.ErrSharedDir) {
		t.Fatalf("%q, %v; want ErrSharedDir", raw, err)
	}
}

// A symbolic link at the name is refused, even to a file the rules would
// read; the file itself is read.
func TestReadUnswappableRefusesALink(t *testing.T) {
	_, path := inDir(t, 0o755)
	link := filepath.Join(t.TempDir(), "link.jsonl")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if raw, err := files.ReadUnswappable(link, 1<<10, 0o022); !errors.Is(err, files.ErrLink) || raw != nil {
		t.Fatalf("%q, %v; want ErrLink", raw, err)
	}
	if _, err := files.ReadUnswappable(path, 1<<10, 0o022); err != nil {
		t.Fatalf("the file itself: %v", err)
	}
}

// The file's own bits are still judged, and ReadRegular is unchanged: it
// reads a file in a directory others may write, and through a link.
func TestReadUnswappableKeepsReadRegularsRules(t *testing.T) {
	_, path := inDir(t, 0o700)
	if err := os.Chmod(path, 0o664); err != nil { //nolint:gosec // G302: a log the group may write, which the read refuses
		t.Fatal(err)
	}
	if _, err := files.ReadUnswappable(path, 1<<10, 0o022); !errors.Is(err, files.ErrMode) {
		t.Fatalf("a group-writable file: %v, want ErrMode", err)
	}
	_, shared := inDir(t, 0o777)
	link := filepath.Join(t.TempDir(), "link.jsonl")
	if err := os.Symlink(shared, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{shared, link} {
		if _, err := files.ReadRegular(p, 1<<10, 0o022); err != nil {
			t.Errorf("ReadRegular(%s): %v", p, err)
		}
	}
}

// An entry put at the name between the Lstat and the open, a link or another
// file, is not the file judged, and is not read.
func TestReadUnswappableRefusesAnEntrySwappedInBeforeTheOpen(t *testing.T) {
	for name, swap := range map[string]func(root *os.Root, name string) error{
		"a link": func(root *os.Root, name string) error {
			return errors.Join(root.Rename(name, "judged"), root.Symlink("other", name))
		},
		"another file": func(root *os.Root, name string) error { return root.Rename("other", name) },
	} {
		dir, path := inDir(t, 0o700)
		if err := os.WriteFile(filepath.Join(dir, "other"), []byte("{\"forged\":1}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		files.BeforeUnswappableOpen(t, func(root *os.Root, n string) {
			if err := swap(root, n); err != nil {
				t.Error(err)
			}
		})
		if raw, err := files.ReadUnswappable(path, 1<<10, 0o022); !errors.Is(err, files.ErrNotJudged) || raw != nil {
			t.Errorf("%s: %q, %v; want ErrNotJudged", name, raw, err)
		}
	}
}
