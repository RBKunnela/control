//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package segmentlog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/files"
)

// TestARestoreLeavesADirectoryMadeAfterItsCheck: an empty directory made at
// the restore's name once its copy passed the check, before the rename,
// refuses the restore; that directory stays as it was made and the copy is
// removed.
func TestARestoreLeavesADirectoryMadeAfterItsCheck(t *testing.T) {
	src := backedUpLog(t)
	parent := t.TempDir()
	dir := filepath.Join(parent, "restored")
	var made os.FileInfo
	was := checked
	checked = func(string) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		made = lstatOf(t, dir)
	}
	t.Cleanup(func() { checked = was })
	if _, err := restoreOf(src, dir); !errors.Is(err, ErrTarget) {
		t.Errorf("Restore onto a directory made after its check: %v, want ErrTarget", err)
	}
	if now := lstatOf(t, dir); !os.SameFile(made, now) {
		t.Error("the directory made at the restore's name was replaced")
	}
	if names := dirNames(t, dir); len(names) != 0 {
		t.Errorf("the directory made holds %q, want it left empty", names)
	}
	if names := dirNames(t, parent); !slices.Equal(names, []string{"restored"}) {
		t.Errorf("the parent holds %q, want the directory made alone", names)
	}
}

// TestACopyWhoseParentDoesNotSyncSaysItIsInPlace: when the parent of a
// finished copy cannot be synced, a backup and a restore are refused with an
// error that names the copy as in place and checked, and the copy is there.
func TestACopyWhoseParentDoesNotSyncSaysItIsInPlace(t *testing.T) {
	was := syncParent
	syncParent = func(*os.Root) error { return errors.New("the sync is refused") }
	t.Cleanup(func() { syncParent = was })
	src := backedUpLog(t)
	for name, copyLog := range map[string]func(dir string) error{
		"backup":  func(dir string) error { _, err := Backup(src, dir, 1<<10); return err },
		"restore": func(dir string) error { _, err := restoreOf(src, dir); return err },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "copy")
			err := copyLog(dir)
			if err == nil || !strings.Contains(err.Error(), "the copy is in place at "+strconv.Quote(dir)+" and checked") {
				t.Errorf("a %s whose parent does not sync: %v; want it to say the copy is in place at %s", name, err, dir)
			}
			if _, err := inspect(settings{Kind: config(dir, 12, 64).Kind, Dir: dir, AnyKind: true, MaxLineBytes: 1 << 10}); err != nil {
				t.Errorf("the copy the %s left: %v", name, err)
			}
		})
	}
}

// TestACopyWhoseParentIsSwappedWhileOpenIsRefused: a copy's parent that a
// link to another directory replaces between its open and the resolving of
// its path refuses a backup and a restore, and nothing is written in either
// directory.
func TestACopyWhoseParentIsSwappedWhileOpenIsRefused(t *testing.T) {
	src := backedUpLog(t)
	for name, copyLog := range map[string]func(dir string) error{
		"backup":  func(dir string) error { _, err := Backup(src, dir, 1<<10); return err },
		"restore": func(dir string) error { _, err := restoreOf(src, dir); return err },
	} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			parent, moved, other := filepath.Join(base, "parent"), filepath.Join(base, "moved"), filepath.Join(base, "other")
			for _, dir := range []string{parent, other} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			was := parentOpened
			parentOpened = func(string) {
				if err := os.Rename(parent, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, parent); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { parentOpened = was })
			err := copyLog(filepath.Join(parent, "copy"))
			if !errors.Is(err, ErrTarget) || !strings.Contains(err.Error(), strconv.Quote(parent)+" changed while it was opened") {
				t.Errorf("a %s whose parent was swapped while open: %v; want ErrTarget naming it changed while it was opened", name, err)
			}
			for _, dir := range []string{moved, other} {
				if names := dirNames(t, dir); len(names) != 0 {
					t.Errorf("the %s wrote %q in %s", name, names, dir)
				}
			}
		})
	}
}

func lstatOf(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// TestARestoreNeitherClosedNorSyncedSaysItIsInPlaceOnce: a restore whose
// rename took the name, whose directory then did not close and whose parent
// did not sync says once that the copy is in place, with both causes.
func TestARestoreNeitherClosedNorSyncedSaysItIsInPlaceOnce(t *testing.T) {
	wasRename, wasSync := renameIn, syncParent
	renameIn = func(root *os.Root, from, to string) error {
		if err := files.RenameNoReplaceIn(root, from, to); err != nil {
			return err
		}
		return fmt.Errorf("%w: the close is refused", files.ErrRenamedNotClosed)
	}
	syncParent = func(*os.Root) error { return errors.New("the sync is refused") }
	t.Cleanup(func() { renameIn, syncParent = wasRename, wasSync })
	dir := filepath.Join(t.TempDir(), "restored")
	_, err := restoreOf(backedUpLog(t), dir)
	if err == nil {
		t.Fatal("a restore neither closed nor synced was not refused")
	}
	msg := err.Error()
	if n := strings.Count(msg, "the copy is in place"); n != 1 || !strings.Contains(msg, "the copy is in place at "+strconv.Quote(dir)+" and checked") ||
		!strings.Contains(msg, "the close is refused") || !strings.Contains(msg, "the sync is refused") {
		t.Errorf("a restore neither closed nor synced: %q; want the copy named in place once, with both causes", msg)
	}
}
