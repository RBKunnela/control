//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package segmentlog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

const sideBody = `{"planes":{"plane-a":2}}` + "\n"

// sideLog is a closed log of kind with "aaa" live and a SideFile beside it.
func sideLog(t *testing.T, kind string) string {
	t.Helper()
	cfg := config(filepath.Join(t.TempDir(), "log"), 64, 1<<10)
	cfg.LogID, cfg.LogKind = "log-a", kind
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Dir, SideFile), []byte(sideBody), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg.Dir
}

// TestACopyOfACheckpointLogCarriesItsSideFile: a backup of a checkpoint
// log holds its SideFile byte for byte, and so does a log restored from that
// backup; a copy of a log of another kind holds none.
func TestACopyOfACheckpointLogCarriesItsSideFile(t *testing.T) {
	bak := filepath.Join(t.TempDir(), "bak")
	if _, err := Backup(sideLog(t, CheckpointKind), bak, 1<<10); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(bak, restored, 1<<10, clockAt(1_800_000_100)); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for _, dir := range []string{bak, restored} {
		if got := fileText(t, filepath.Join(dir, SideFile)); got != sideBody {
			t.Errorf("%s holds %q, want %q", dir, got, sideBody)
		}
		if info, err := os.Lstat(filepath.Join(dir, SideFile)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s's side file: %v, %v; want mode 0600", dir, info, err)
		}
	}
	other := filepath.Join(t.TempDir(), "other")
	if _, err := Backup(sideLog(t, "observations"), other, 1<<10); err != nil {
		t.Fatalf("Backup of another kind: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(other, SideFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a backup of an observation log holds a side file: %v", err)
	}
}

// TestACopyWhoseSideFileIsNotTheOneCopiedIsRefused: a copy whose SideFile
// changed, went missing, or appeared after it was written is refused at its
// check and removed, by a backup and by a restore.
func TestACopyWhoseSideFileIsNotTheOneCopiedIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		side   bool
		change func(t *testing.T, dir string)
	}{
		"a byte changed": {true, func(t *testing.T, dir string) { rewrite(t, filepath.Join(dir, SideFile), "2", "3") }},
		"removed": {true, func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, SideFile)); err != nil {
				t.Fatal(err)
			}
		}},
		"one not copied": {false, func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, SideFile), []byte(sideBody), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			src := sideLog(t, CheckpointKind)
			if !c.side {
				if err := os.Remove(filepath.Join(src, SideFile)); err != nil {
					t.Fatal(err)
				}
			}
			bak := filepath.Join(t.TempDir(), "bak")
			if _, err := Backup(src, bak, 1<<10); err != nil {
				t.Fatalf("Backup: %v", err)
			}
			onCopied(t, c.change)
			for op, copyIt := range map[string]func(dest string) error{
				"backup": func(dest string) error { _, err := Backup(src, dest, 1<<10); return err },
				"restore": func(dest string) error {
					_, err := Restore(bak, dest, 1<<10, clockAt(1_800_000_100))
					return err
				},
			} {
				dest := filepath.Join(t.TempDir(), "copy")
				if err := copyIt(dest); !errors.Is(err, ErrCopy) {
					t.Errorf("%s = %v; want ErrCopy", op, err)
				}
				if names := dirNames(t, filepath.Dir(dest)); len(names) != 0 {
					t.Errorf("%s left %v", op, names)
				}
			}
		})
	}
}

// TestASideFileOfTwoNamesIsRefused: a SideFile with another name is refused
// where the log's own names are judged, by a writer and by a copy's source.
func TestASideFileOfTwoNamesIsRefused(t *testing.T) {
	dir := sideLog(t, CheckpointKind)
	if err := os.Link(filepath.Join(dir, SideFile), filepath.Join(t.TempDir(), "other")); err != nil {
		t.Fatal(err)
	}
	cfg := config(dir, 64, 1<<10)
	cfg.LogID, cfg.LogKind = "log-a", CheckpointKind
	if l, err := openKind(cfg); err == nil {
		_ = l.Close()
		t.Error("the log opened")
	}
	if _, err := Backup(dir, filepath.Join(t.TempDir(), "bak"), 1<<10); err == nil {
		t.Error("the log was backed up")
	}
}

// TestASideFileChangedBeforeItIsCopiedIsRefused: a SideFile whose mode or
// names change after the source was judged and before it is copied is
// refused by its descriptor, and the copy removed.
func TestASideFileChangedBeforeItIsCopiedIsRefused(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, path string){
		"the group and others may write it": func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // G302: the mode under test
				t.Fatal(err)
			}
		},
		"it has a second name": func(t *testing.T, path string) {
			if err := os.Link(path, filepath.Join(t.TempDir(), "other")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			src := sideLog(t, CheckpointKind)
			was := sideCopying
			t.Cleanup(func() { sideCopying = was })
			sideCopying = func(dir string) { change(t, filepath.Join(dir, SideFile)) }
			bak := filepath.Join(t.TempDir(), "bak")
			if _, err := Backup(src, bak, 1<<10); !errors.Is(err, ErrDirectory) {
				t.Errorf("Backup = %v; want ErrDirectory", err)
			}
			if names := dirNames(t, filepath.Dir(bak)); len(names) != 0 {
				t.Errorf("Backup left %v", names)
			}
		})
	}
}
