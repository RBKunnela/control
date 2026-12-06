package spool_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/spool"
)

// TestTheSpoolLeavesTheCheckpointLogBesideIt: a directory named NestedDir
// is the checkpoint log's and the spool opens beside it; a regular file of
// that name, a link to a directory and a directory of another name are
// still foreign.
func TestTheSpoolLeavesTheCheckpointLogBesideIt(t *testing.T) {
	if spool.NestedDir != "checkpoints" {
		t.Fatalf("NestedDir = %q", spool.NestedDir)
	}
	opts := func(dir string) spool.Options {
		return spool.Options{Dir: dir, MaxBytes: 1 << 20, SegmentBytes: 1 << 16}
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "checkpoints"), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := spool.Open(opts(dir))
	if err != nil {
		t.Fatalf("Open beside the checkpoint log = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for name, make := range map[string]func(string) error{
		"a file named checkpoints": func(d string) error { return os.WriteFile(filepath.Join(d, "checkpoints"), nil, 0o600) },
		"a link named checkpoints": func(d string) error { return os.Symlink(t.TempDir(), filepath.Join(d, "checkpoints")) },
		"another directory":        func(d string) error { return os.Mkdir(filepath.Join(d, "other"), 0o700) },
	} {
		d := t.TempDir()
		if err := make(d); err != nil {
			t.Fatal(err)
		}
		if _, err := spool.Open(opts(d)); !errors.Is(err, spool.ErrForeignFile) {
			t.Errorf("%s: Open = %v, want ErrForeignFile", name, err)
		}
	}
}

// TestTheSpoolLeavesTheCheckpointCursorBesideIt: regular files named
// NestedCursor and NestedCursorTemp are the checkpoint exporter's and the
// spool opens beside them; a directory or a link of the first name is still
// foreign.
func TestTheSpoolLeavesTheCheckpointCursorBesideIt(t *testing.T) {
	if spool.NestedCursor != "checkpoints.cursor" {
		t.Fatalf("NestedCursor = %q", spool.NestedCursor)
	}
	opts := func(dir string) spool.Options {
		return spool.Options{Dir: dir, MaxBytes: 1 << 20, SegmentBytes: 1 << 16}
	}
	if spool.NestedCursorTemp != "checkpoints.cursor.tmp" {
		t.Fatalf("NestedCursorTemp = %q", spool.NestedCursorTemp)
	}
	dir := t.TempDir()
	for _, name := range []string{"checkpoints.cursor", "checkpoints.cursor.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := spool.Open(opts(dir))
	if err != nil {
		t.Fatalf("Open beside the checkpoint cursor = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for name, make := range map[string]func(string) error{
		"a directory named checkpoints.cursor": func(d string) error { return os.Mkdir(filepath.Join(d, "checkpoints.cursor"), 0o700) },
		"a link named checkpoints.cursor": func(d string) error {
			return os.Symlink(filepath.Join(t.TempDir(), "f"), filepath.Join(d, "checkpoints.cursor"))
		},
		"a directory named checkpoints.cursor.tmp": func(d string) error {
			return os.Mkdir(filepath.Join(d, "checkpoints.cursor.tmp"), 0o700)
		},
	} {
		d := t.TempDir()
		if err := make(d); err != nil {
			t.Fatal(err)
		}
		if _, err := spool.Open(opts(d)); !errors.Is(err, spool.ErrForeignFile) {
			t.Errorf("%s: Open = %v, want ErrForeignFile", name, err)
		}
	}
}
