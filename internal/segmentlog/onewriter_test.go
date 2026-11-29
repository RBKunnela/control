package segmentlog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// openUnlockedLive opens a live file as openTestLive does and takes no lock
// on it.
func openUnlockedLive(root *os.Root, name string) (LiveFile, error) {
	f, err := openCut(root, name)
	if err != nil {
		return nil, err
	}
	return testLive{f}, nil
}

// putAt puts a new file holding body at path, in place of what was there.
func putAt(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path+".new", []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// TestASecondWriterIsRefusedWithTheLockFileUnlinkedAndNoLiveFile: with
// segments.lock unlinked under a writer that has no live file, one that has
// appended nothing or sealed every line, a second writer is refused; the
// first one closed, it opens.
func TestASecondWriterIsRefusedWithTheLockFileUnlinkedAndNoLiveFile(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		cfg := config(logDir(t), 8, 64)
		l := openLog(t, cfg)
		if sealed {
			mustAppend(t, l, "aaa")
			if err := l.Seal(); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(cfg.Dir, LockName)); err != nil {
			t.Fatal(err)
		}
		if second, err := openSegments(cfg); !errors.Is(err, ErrLocked) {
			if second != nil {
				_ = second.Close()
			}
			t.Errorf("sealed %v: a second writer = %v, want ErrLocked", sealed, err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		_ = openLog(t, cfg).Close()
	}
}

// TestAPruneBesideAnOpenWriterIsRefused: a pruner opening beside a writer
// that holds the log, with segments.lock replaced by a new file, is refused,
// so the writer's next seal cannot name sealed a segment the prune removed;
// the writer closed, the log opens and the prune goes through.
func TestAPruneBesideAnOpenWriterIsRefused(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa", "bbb")
	mustAppend(t, l, "ccc")
	if err := l.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	writer := openLog(t, cfg)
	putAt(t, filepath.Join(cfg.Dir, LockName), "")
	if pruner, err := openSegments(cfg); !errors.Is(err, ErrLocked) {
		if pruner != nil {
			t.Logf("the pruner's Prune(1): %v", pruner.Prune(1))
			_ = pruner.Close()
		}
		t.Errorf("a pruner beside the writer = %v, want ErrLocked", err)
	}
	mustAppend(t, writer, "ddd", "eee")
	mustAppend(t, writer, "fff")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := openLog(t, cfg).Prune(1); err != nil {
		t.Errorf("Prune(1) with the writer closed = %v", err)
	}
}

// TestAReplacedLockFileWithNoLiveFileReadsHeld: segments.lock replaced by a
// new file under a writer with no live file reads as held; the writer closed,
// the log is free.
func TestAReplacedLockFileWithNoLiveFileReadsHeld(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	putAt(t, filepath.Join(cfg.Dir, LockName), "")
	wantHolding(t, r, recordlog.HoldingHeld, "with the lock file replaced and no live file")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	wantHolding(t, r, recordlog.HoldingFree, "with the writer closed")
}

// TestAReplacedLockAndLiveFileReadHeld: segments.lock and the live file both
// replaced by copies under a writer read as held; the writer closed, the
// log is free.
func TestAReplacedLockAndLiveFileReadHeld(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(cfg.Dir, LiveName)
	putAt(t, filepath.Join(cfg.Dir, LockName), "")
	putAt(t, live, fileText(t, live))
	wantHolding(t, r, recordlog.HoldingHeld, "with the lock file and the live file replaced")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	wantHolding(t, r, recordlog.HoldingFree, "with the writer closed")
}

// TestAnOpenerThatDoesNotLockTheLiveFileIsRefused: a live file its opener
// left unlocked fails the append that opened it and refuses an open that
// finds it; opened by an opener that locks it, it takes the append.
func TestAnOpenerThatDoesNotLockTheLiveFileIsRefused(t *testing.T) {
	cfg := config(logDir(t), 64, 256)
	cfg.OpenLive = openUnlockedLive
	l := openLog(t, cfg)
	if err := l.Append(context.Background(), []byte("aaa\n")); !errors.Is(err, ErrLiveUnlocked) ||
		!errors.Is(err, ErrFailed) {
		t.Errorf("an append whose live file was left unlocked = %v, want ErrFailed and ErrLiveUnlocked", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if again, err := openSegments(cfg); !errors.Is(err, ErrLiveUnlocked) {
		if again != nil {
			_ = again.Close()
		}
		t.Errorf("an open whose live file is left unlocked = %v, want ErrLiveUnlocked", err)
	}
	cfg.OpenLive = openTestLive
	mustAppend(t, openLog(t, cfg), "bbb")
}

// TestACopyOfTheLogAtItsPathIsUnknown: a writer's log moved aside and copied
// back to its path, every file the same, reads unknown to a reader that
// inspected the original, never free.
func TestACopyOfTheLogAtItsPathIsUnknown(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	r, err := Inspect(readConfig(cfg.Dir))
	if err != nil {
		t.Fatal(err)
	}
	aside := cfg.Dir + ".old"
	if err := os.Rename(cfg.Dir, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range dirNames(t, aside) {
		putAt(t, filepath.Join(cfg.Dir, name), fileText(t, filepath.Join(aside, name)))
	}
	wantHolding(t, r, recordlog.HoldingUnknown, "with a copy of the log at its path")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// openLinkedLive opens and locks the live file as openTestLive does, then
// moves it to name.x and leaves a link to it at name.
func openLinkedLive(root *os.Root, name string) (LiveFile, error) {
	f, err := openTestLive(root, name)
	if err != nil {
		return nil, err
	}
	if err := root.Rename(name, name+".x"); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err := root.Symlink(name+".x", name); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// TestALiveFileWhoseLockCannotBeAskedRefusesTheAppend: a live file locked by
// its opener and then put behind a link at its name, so its lock cannot be
// asked through the name, refuses the append that opened it as the link it
// is, not as unlocked, and nothing is written to it.
func TestALiveFileWhoseLockCannotBeAskedRefusesTheAppend(t *testing.T) {
	cfg := config(logDir(t), 64, 256)
	cfg.OpenLive = openLinkedLive
	l := openLog(t, cfg)
	err := l.Append(context.Background(), []byte("aaa\n"))
	if !errors.Is(err, ErrDirectory) || errors.Is(err, ErrLiveUnlocked) {
		t.Errorf("an append whose live file's lock cannot be asked = %v, want ErrDirectory and not ErrLiveUnlocked", err)
	}
	if got := fileText(t, filepath.Join(cfg.Dir, LiveName+".x")); got != "" {
		t.Errorf("the live file holds %q after the refused append, want nothing", got)
	}
}

// TestALiveLockAskedInErrorRefusesTheAppendAndLeavesTheLogUsable: an append
// whose live file's lock answers an error when asked is refused with that
// error, neither as unlocked nor failing the log; asked again once it
// answers, the next append is taken alone.
func TestALiveLockAskedInErrorRefusesTheAppendAndLeavesTheLogUsable(t *testing.T) {
	cfg := config(logDir(t), 64, 256)
	l := openLog(t, cfg)
	errAsk := errors.New("the lock cannot be asked")
	t.Cleanup(func() { heldByWriter = HeldByWriter })
	heldByWriter = func(*os.File) (bool, error) { return false, errAsk }
	err := l.Append(context.Background(), []byte("aaa\n"))
	if !errors.Is(err, errAsk) || errors.Is(err, ErrLiveUnlocked) || errors.Is(err, ErrFailed) {
		t.Errorf("an append whose live lock answers an error = %v, want that error, not ErrLiveUnlocked or ErrFailed", err)
	}
	heldByWriter = HeldByWriter
	mustAppend(t, l, "bbb")
	if got := fileText(t, filepath.Join(cfg.Dir, LiveName)); got != "bbb\n" {
		t.Errorf("the live file holds %q, want %q", got, "bbb\n")
	}
}

// TestALiveFileWithLinesPutAtTheNameAfterASealFailsTheLog: a file holding a
// line put at the live name once a seal renamed the live file is refused by
// the next append, which fails the log and writes nothing to it, so no seal
// names its bytes.
func TestALiveFileWithLinesPutAtTheNameAfterASealFailsTheLog(t *testing.T) {
	cfg := config(logDir(t), 64, 256)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	if err := l.Seal(); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(cfg.Dir, LiveName)
	putAt(t, live, "zzz\n")
	err := l.Append(context.Background(), []byte("bbb\n"))
	if !errors.Is(err, ErrFailed) || !errors.Is(err, ErrLiveChanged) {
		t.Errorf("an append onto a file put at the live name = %v, want ErrFailed and ErrLiveChanged", err)
	}
	if err := l.Seal(); !errors.Is(err, ErrFailed) {
		t.Errorf("a seal after it = %v, want ErrFailed", err)
	}
	if got := fileText(t, live); got != "zzz\n" {
		t.Errorf("the file put at the live name holds %q, want %q", got, "zzz\n")
	}
}
