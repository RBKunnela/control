package checkpointlog

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/guardana/control/internal/spool"
)

// TestTheCursorIsTheFileTheSpoolLeaves: the spool takes the cursor's file
// as no file of its own.
func TestTheCursorIsTheFileTheSpoolLeaves(t *testing.T) {
	if CursorFile != spool.NestedCursor {
		t.Fatalf("CursorFile %q, the spool leaves %q", CursorFile, spool.NestedCursor)
	}
}

// TestACursorKeepsItsPositionAcrossOpens: a position stored is the one a
// cursor of the same log loads again, a shorter one replacing a longer one
// whole; none stored and one of another log load as 0.
func TestACursorKeepsItsPositionAcrossOpens(t *testing.T) {
	dir := spoolDir(t)
	wantLoad(t, dir, "log-a", 0)
	store(t, dir, 12345)
	wantLoad(t, dir, "log-a", 12345)
	store(t, dir, 7)
	wantLoad(t, dir, "log-a", 7)
	wantLoad(t, dir, "log-b", 0)
	info, err := os.Lstat(filepath.Join(dir, CursorFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 && runtime.GOOS != "windows" {
		t.Errorf("the cursor's file is of mode %v", info.Mode())
	}
}

// store stores at as the position of log-a's cursor in dir.
func store(t *testing.T, dir string, at uint64) {
	t.Helper()
	if err := NewCursor(dir, "log-a").Store(at); err != nil {
		t.Fatal(err)
	}
}

// wantLoad holds a fresh cursor of logID in dir to load want, with no error.
func wantLoad(t *testing.T, dir, logID string, want uint64) {
	t.Helper()
	if at, err := NewCursor(dir, logID).Load(); err != nil || at != want {
		t.Errorf("a cursor of %s: Load = %d, %v; want %d", logID, at, err, want)
	}
}

// TestACursorItCannotReadIsAnError: a file that is not one cursor line
// loads as 0 with an error, never as a position.
func TestACursorItCannotReadIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"empty":            "",
		"no line end":      "log-a 3",
		"two lines":        "log-a 3\nlog-a 4\n",
		"no position":      "log-a\n",
		"a sign":           "log-a +3\n",
		"a leading zero":   "log-a 03\n",
		"two spaces":       "log-a  3\n",
		"past uint64":      "log-a 18446744073709551616\n",
		"a carriage":       "log-a 3\r\n",
		"too long":         "log-" + string(make([]byte, 200)) + " 3\n",
		"another log's 03": "log-b 03\n",
	} {
		dir := spoolDir(t)
		if err := os.WriteFile(filepath.Join(dir, CursorFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if at, err := NewCursor(dir, "log-a").Load(); err == nil || at != 0 {
			t.Errorf("%s: Load = %d, %v; want 0 and an error", name, at, err)
		}
	}
}

// TestACursorWritesNoFileItDidNotMake: a link at the cursor's name is
// refused, and the file it names keeps its bytes.
func TestACursorWritesNoFileItDidNotMake(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need privileges on windows")
	}
	dir := spoolDir(t)
	target := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(target, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, CursorFile)); err != nil {
		t.Fatal(err)
	}
	if err := NewCursor(dir, "log-a").Store(3); err == nil {
		t.Error("Store wrote through a link")
	}
	if _, err := NewCursor(dir, "log-a").Load(); err == nil {
		t.Error("Load read through a link")
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "kept\n" { //nolint:gosec // G304: a test's own temporary file
		t.Errorf("the linked file holds %q, %v", raw, err)
	}
	if err := os.Remove(filepath.Join(dir, CursorFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, CursorFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := NewCursor(dir, "log-a").Store(3); !errors.Is(err, ErrCursor) {
		t.Errorf("a directory at the cursor's name: Store = %v, want ErrCursor", err)
	}
}

// TestTheCursorTempIsTheFileTheSpoolLeaves: the spool takes the file a
// position is written to before its rename as no file of its own.
func TestTheCursorTempIsTheFileTheSpoolLeaves(t *testing.T) {
	if CursorTemp != spool.NestedCursorTemp {
		t.Fatalf("CursorTemp %q, the spool leaves %q", CursorTemp, spool.NestedCursorTemp)
	}
}

// TestACursorOfTwoNamesIsRefused: a cursor file with another name elsewhere
// is neither read nor stored, and the file behind the other name keeps its
// bytes.
func TestACursorOfTwoNamesIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no link count on windows")
	}
	dir := spoolDir(t)
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("log-a 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(dir, CursorFile)); err != nil {
		t.Fatal(err)
	}
	if at, err := NewCursor(dir, "log-a").Load(); !errors.Is(err, ErrCursor) || at != 0 {
		t.Errorf("Load of a cursor of two names = %d, %v; want 0 and ErrCursor", at, err)
	}
	if err := NewCursor(dir, "log-a").Store(7); !errors.Is(err, ErrCursor) {
		t.Errorf("Store over a cursor of two names = %v, want ErrCursor", err)
	}
	if raw, err := os.ReadFile(other); err != nil || string(raw) != "log-a 4\n" { //nolint:gosec // G304: a test's own temporary file
		t.Errorf("the other name's file holds %q, %v", raw, err)
	}
}

// TestACursorIsStoredByARename: each position goes to a file of its own,
// renamed over the cursor's name, so a store torn by a crash leaves the last
// position whole; a temporary file a crash left, even one with another name
// elsewhere, is replaced and that other file keeps its bytes.
func TestACursorIsStoredByARename(t *testing.T) {
	dir := spoolDir(t)
	store(t, dir, 1)
	first, err := os.Lstat(filepath.Join(dir, CursorFile))
	if err != nil {
		t.Fatal(err)
	}
	store(t, dir, 2)
	second, err := os.Lstat(filepath.Join(dir, CursorFile))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(first, second) {
		t.Error("the second position was written into the first's file")
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(dir, CursorTemp)); err != nil {
		t.Fatal(err)
	}
	store(t, dir, 3)
	wantLoad(t, dir, "log-a", 3)
	if raw, err := os.ReadFile(other); err != nil || string(raw) != "kept\n" { //nolint:gosec // G304: a test's own temporary file
		t.Errorf("the left temporary file's other name holds %q, %v", raw, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, CursorTemp)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a store left its temporary file: %v", err)
	}
}
