//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package segmentlog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// TestARestoreOfATornSourceIsRefused: a source whose live segment ends in
// part of a line, which no backup leaves, is refused and nothing is made.
func TestARestoreOfATornSourceIsRefused(t *testing.T) {
	src := backedUpLog(t)
	f, err := os.OpenFile(filepath.Join(src, LiveName), os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("ii")
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if _, err := restoreOf(src, filepath.Join(parent, "restored")); !errors.Is(err, ErrLiveTorn) {
		t.Errorf("Restore of a torn source: %v, want ErrLiveTorn", err)
	}
	if names := dirNames(t, parent); len(names) != 0 {
		t.Errorf("the parent after a refused restore holds %q, want nothing", names)
	}
}

// TestARestoreRefusedAtItsRenameRemovesItsCopy: a directory made at the
// restore's name while its copy is checked refuses the rename, and the
// parent is left holding that directory alone.
func TestARestoreRefusedAtItsRenameRemovesItsCopy(t *testing.T) {
	src := backedUpLog(t)
	parent := t.TempDir()
	dir := filepath.Join(parent, "restored")
	onCopied(t, func(t *testing.T, _ string) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := restoreOf(src, dir); !errors.Is(err, ErrTarget) {
		t.Errorf("Restore onto a directory made meanwhile: %v, want ErrTarget", err)
	}
	if names := dirNames(t, parent); !slices.Equal(names, []string{"restored"}) {
		t.Errorf("the parent holds %q, want the directory made alone", names)
	}
	if names := dirNames(t, dir); len(names) != 0 {
		t.Errorf("the directory made holds %q, want it left empty", names)
	}
}

// TestACopyToANameTakenMakesNoCopy: a backup or a restore to a name that
// exists is refused before anything is copied.
func TestACopyToANameTakenMakesNoCopy(t *testing.T) {
	for name, copyLog := range map[string]func(src, dir string) error{
		"backup":  func(src, dir string) error { _, err := Backup(src, dir, 1<<10); return err },
		"restore": func(src, dir string) error { _, err := restoreOf(src, dir); return err },
	} {
		t.Run(name, func(t *testing.T) {
			src := backedUpLog(t)
			dir := filepath.Join(t.TempDir(), "taken")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			onCopied(t, func(t *testing.T, copied string) { t.Errorf("a copy was made at %s for a name taken", copied) })
			if err := copyLog(src, dir); !errors.Is(err, ErrTarget) {
				t.Errorf("a %s to a name taken: %v, want ErrTarget", name, err)
			}
		})
	}
}

// TestARestoreSealsTheLiveSegmentItCopied: the restored log names the live
// segment it copied sealed at the restore's clock, with the lines it held,
// and its next segment live and empty.
func TestARestoreSealsTheLiveSegmentItCopied(t *testing.T) {
	src := backedUpLog(t)
	dir := filepath.Join(t.TempDir(), "restored")
	m, err := restoreOf(src, dir)
	if err != nil {
		t.Fatal(err)
	}
	last := m.Segments[len(m.Segments)-1]
	if last.Seq != 3 || last.State != StateSealed || last.Lines != 3 || !last.SealedAt.Equal(restoredAt()) || m.Live.Seq != 4 || m.Live.Lines != 0 {
		t.Errorf("the restored log names %+v last and %+v live; want segment 3 sealed at %s with 3 lines, segment 4 live and empty",
			last, m.Live, restoredAt())
	}
	if got := fileText(t, filepath.Join(dir, LiveName)); got != "" {
		t.Errorf("the restored live file holds %q, want nothing", got)
	}
	cfg := config(dir, 12, 64)
	cfg.LogID, cfg.LogKind = "log-a", "observations"
	l := openLog(t, cfg)
	mustAppend(t, l, "iii")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := fileText(t, filepath.Join(dir, LiveName)); got != "iii\n" {
		t.Errorf("a write after the restore went to a live file holding %q, want only its own line", got)
	}
}

// TestARenameNeverReplacesADirectoryMadeAtItsName: while another process
// makes and removes an empty directory at the name, over and over, the
// rename of a restore's copy either takes the name when it is absent or is
// refused; it never takes the place of a directory standing there.
func TestARenameNeverReplacesADirectoryMadeAtItsName(t *testing.T) {
	parent := t.TempDir()
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	tg := &target{parent: root, dir: parent, name: "restored"}
	dir := filepath.Join(parent, "restored")
	met := 0
	for i := range 3000 {
		if err := os.Mkdir(filepath.Join(parent, ".tmp"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(parent, ".tmp", "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		stop, replaced := make(chan struct{}), make(chan bool, 1)
		go func() { replaced <- makeAndRemove(dir, stop) }()
		err := renameOf(tg, ".tmp")
		close(stop)
		if <-replaced {
			t.Fatalf("rename %d (%v) took the place of the empty directory made at %s", i, err, dir)
		}
		if errors.Is(err, ErrTarget) {
			met++
		}
		if err := errors.Join(os.RemoveAll(filepath.Join(parent, ".tmp")), os.RemoveAll(dir)); err != nil {
			t.Fatal(err)
		}
	}
	if met == 0 {
		t.Fatal("no rename met a directory at its name: the race was not run")
	}
}

// makeAndRemove makes an empty directory at dir and removes it again until
// stop, or until dir holds what it did not make, and reports whether a
// directory it made was replaced before it removed it.
func makeAndRemove(dir string, stop <-chan struct{}) bool {
	for {
		select {
		case <-stop:
			return false
		default:
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return false
			}
			continue
		}
		if err := os.Remove(dir); err != nil {
			return errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)
		}
	}
}
