package segmentlog

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestALogLeavesTheDirectoryBesideIt: a directory named NestedDir in a log's
// directory is passed over by a writer, a reader and a copy's source; a file
// of that name, a link to a directory, and a directory the group may reach
// are refused where the log's own names are judged.
func TestALogLeavesTheDirectoryBesideIt(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, config(dir, 64, 1<<10))
	mustAppend(t, l, "a")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, NestedDir), 0o700); err != nil {
		t.Fatal(err)
	}
	again := openLog(t, config(dir, 64, 1<<10))
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectAt(dir, 1<<10); err != nil {
		t.Errorf("Inspect beside the directory = %v", err)
	}
	if _, err := inspectFree(dir, 1<<10); err != nil {
		t.Errorf("a copy's source beside the directory = %v", err)
	}
	for name, edit := range map[string]func(string) error{
		"a file":                func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"a link":                func(p string) error { return os.Symlink(t.TempDir(), p) },
		"a directory open wide": func(p string) error { return errors.Join(os.Mkdir(p, 0o700), os.Chmod(p, 0o770)) }, //nolint:gosec // G302: the mode under test
	} {
		path := filepath.Join(dir, NestedDir)
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := edit(path); err != nil {
			t.Fatal(err)
		}
		if l, err := openKind(config(dir, 64, 1<<10)); err == nil {
			_ = l.Close()
			t.Errorf("%s: the log opened", name)
		}
		if _, err := inspectFree(dir, 1<<10); err == nil {
			t.Errorf("%s: the log was judged a source to copy", name)
		}
	}
}

// TestALogLeavesTheFileItsOwnerKeepsBesideIt: a regular file named SideFile
// is passed over by a writer, a reader and a copy's source; a directory and
// a link of that name, and a file the group may write, are refused where the
// log's own names are judged.
func TestALogLeavesTheFileItsOwnerKeepsBesideIt(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, config(dir, 64, 1<<10))
	mustAppend(t, l, "a")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	side := filepath.Join(dir, SideFile)
	if err := os.WriteFile(side, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := openLog(t, config(dir, 64, 1<<10))
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectAt(dir, 1<<10); err != nil {
		t.Errorf("Inspect beside the side file = %v", err)
	}
	if _, err := inspectFree(dir, 1<<10); err != nil {
		t.Errorf("a copy's source beside the side file = %v", err)
	}
	for name, edit := range map[string]func(string) error{
		"a directory":                func(p string) error { return os.Mkdir(p, 0o700) },
		"a link":                     func(p string) error { return os.Symlink(filepath.Join(t.TempDir(), "f"), p) },
		"a file the group may write": func(p string) error { return errors.Join(os.WriteFile(p, nil, 0o600), os.Chmod(p, 0o620)) }, //nolint:gosec // G302: the mode under test
	} {
		if err := os.RemoveAll(side); err != nil {
			t.Fatal(err)
		}
		if err := edit(side); err != nil {
			t.Fatal(err)
		}
		if l, err := openKind(config(dir, 64, 1<<10)); err == nil {
			_ = l.Close()
			t.Errorf("%s: the log opened", name)
		}
		if _, err := inspectFree(dir, 1<<10); err == nil {
			t.Errorf("%s: the log was judged a source to copy", name)
		}
	}
}
