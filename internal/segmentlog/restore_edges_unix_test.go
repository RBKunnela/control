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
	"github.com/guardana/control/internal/recordlog"
)

// TestARestoreOfALogSealedAtItsBackupKeepsItsSegments: a backup taken right
// after a seal, its live segment empty, restores to the segments it names,
// sealed as the writer sealed them, and an empty live segment a writer then
// appends to.
func TestARestoreOfALogSealedAtItsBackupKeepsItsSegments(t *testing.T) {
	cfg := config(filepath.Join(t.TempDir(), "log"), 12, 64)
	cfg.LogID, cfg.LogKind = "log-a", "observations"
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa", "bbb")
	if err := errors.Join(l.Seal(), l.Close()); err != nil {
		t.Fatal(err)
	}
	src, err := inspect(settings{Kind: recordlog.KindSegments, Dir: cfg.Dir, AnyKind: true, MaxLineBytes: 1 << 10})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	m, err := restoreOf(cfg.Dir, dir)
	if err != nil {
		t.Fatalf("Restore of a log sealed at its backup: %v", err)
	}
	if want := src.Manifest(); !slices.Equal(m.Segments, want.Segments) || m.Live.Seq != 2 || m.Live.Lines != 0 {
		t.Errorf("the restored log names %+v and %+v live; want %+v and segment 2 live and empty", m.Segments, m.Live, want.Segments)
	}
	if got, want := fileText(t, filepath.Join(dir, segmentFile(1))), "aaa\nbbb\n"; got != want {
		t.Errorf("the restored segment 1 holds %q, want %q", got, want)
	}
	cfg.Dir = dir
	l = openLog(t, cfg)
	mustAppend(t, l, "ccc")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := fileText(t, filepath.Join(dir, LiveName)); got != "ccc\n" {
		t.Errorf("a write after the restore went to a live file holding %q, want only its own line", got)
	}
}

// TestARestoreWhoseRenameDoesNotCloseSaysItIsInPlace: a restore whose rename
// took the name and then failed to close the directory it ran in says the
// copy is in place, and the copy is there, alone in the parent.
func TestARestoreWhoseRenameDoesNotCloseSaysItIsInPlace(t *testing.T) {
	was := renameIn
	renameIn = func(root *os.Root, from, to string) error {
		if err := files.RenameNoReplaceIn(root, from, to); err != nil {
			return err
		}
		return fmt.Errorf("%w: the close is refused", files.ErrRenamedNotClosed)
	}
	t.Cleanup(func() { renameIn = was })
	src := backedUpLog(t)
	parent := t.TempDir()
	dir := filepath.Join(parent, "restored")
	m, err := restoreOf(src, dir)
	if err == nil || errors.Is(err, ErrTarget) || !strings.Contains(err.Error(), "the copy is in place at "+strconv.Quote(dir)+" and checked") {
		t.Errorf("a restore whose rename did not close: %v; want it to say the copy is in place at %s", err, dir)
	}
	if m.Live.Seq != 4 {
		t.Errorf("the restore returned %+v live, want the restored log's manifest", m.Live)
	}
	if names := dirNames(t, parent); !slices.Equal(names, []string{"restored"}) {
		t.Errorf("the parent holds %q, want the restored log alone", names)
	}
	if _, err := inspect(settings{Kind: recordlog.KindSegments, Dir: dir, AnyKind: true, MaxLineBytes: 1 << 10}); err != nil {
		t.Errorf("the restored log: %v", err)
	}
}

// TestATargetAnywhereInsideTheLogItCopiesIsRefused: a copy whose directory
// would be made in the log's own directory, or in a directory any depth
// below it, is refused before anything is made.
func TestATargetAnywhereInsideTheLogItCopiesIsRefused(t *testing.T) {
	src := backedUpLog(t)
	v, err := inspect(settings{Kind: recordlog.KindSegments, Dir: src, AnyKind: true, MaxLineBytes: 1 << 10})
	if err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(src, "a", "b")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{filepath.Join(src, "copy"), filepath.Join(src, "a", "copy"), filepath.Join(deep, "copy")} {
		tg, err := openTarget(to, v)
		if err == nil {
			tg.close()
		}
		if !errors.Is(err, ErrTarget) || !strings.Contains(err.Error(), "inside the log it copies") {
			t.Errorf("a target at %s: %v, want ErrTarget inside the log", to, err)
		}
	}
	if names := dirNames(t, deep); len(names) != 0 {
		t.Errorf("%s holds %q after the refused targets, want nothing", deep, names)
	}
}

// TestATargetPastALinkIntoTheLogItCopiesIsRefused: a target whose parent is
// a link, outside the log, to a directory inside it is refused as inside the
// log, however deep the directory the link names.
func TestATargetPastALinkIntoTheLogItCopiesIsRefused(t *testing.T) {
	src := backedUpLog(t)
	v, err := inspect(settings{Kind: recordlog.KindSegments, Dir: src, AnyKind: true, MaxLineBytes: 1 << 10})
	if err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(src, "a", "b")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	for name, at := range map[string]string{"one": filepath.Join(src, "a"), "two": deep} {
		if err := os.Symlink(at, filepath.Join(out, name)); err != nil {
			t.Fatal(err)
		}
		to := filepath.Join(out, name, "copy")
		tg, err := openTarget(to, v)
		if err == nil {
			tg.close()
		}
		if !errors.Is(err, ErrTarget) || !strings.Contains(err.Error(), "inside the log it copies") {
			t.Errorf("a target at %s, past a link to %s: %v, want ErrTarget inside the log", to, at, err)
		}
	}
}
