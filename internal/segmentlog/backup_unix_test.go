//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package segmentlog

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// backedUpLog is a closed log of a log id: segment 1 pruned, segment 2
// sealed holding "ccc", "ddd" and "eee", and "fff", "ggg" and "hhh" live.
func backedUpLog(t *testing.T) string {
	t.Helper()
	cfg := config(filepath.Join(t.TempDir(), "log"), 12, 64)
	cfg.LogID, cfg.LogKind = "log-a", "observations"
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa", "bbb")
	mustAppend(t, l, "ccc", "ddd")
	mustAppend(t, l, "eee")
	mustAppend(t, l, "fff", "ggg", "hhh")
	if err := l.Prune(1); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return cfg.Dir
}

// onCopied runs change on each copy made until the test ends.
func onCopied(t *testing.T, change func(t *testing.T, dir string)) {
	t.Helper()
	was := copied
	copied = func(dir string) { change(t, dir) }
	t.Cleanup(func() { copied = was })
}

func rewrite(t *testing.T, path, old, with string) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(raw, []byte(old)) != 1 {
		t.Fatalf("%s holds %q %d times, want once", path, old, bytes.Count(raw, []byte(old)))
	}
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(old), []byte(with), 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

// manifestOf rewrites the copy's manifest as a writer of this package spells
// one of tenant, project and log id over the copy's own segments.
func manifestOf(tenant, project, logID string) func(*testing.T, string) {
	return func(t *testing.T, dir string) {
		v, err := inspect(settings{Kind: recordlog.KindSegments, Dir: dir, AnyKind: true, MaxLineBytes: 1 << 10})
		if err != nil {
			t.Fatal(err)
		}
		body, err := encodeManifest(tenant, project, logID, v.logKind, v.dropped, v.segs)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ManifestName), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// changes are what a copy may hold once written other than what was read:
// each refuses the copy at its check.
var changes = map[string]func(*testing.T, string){
	"a byte in a sealed segment's first line": func(t *testing.T, dir string) {
		rewrite(t, filepath.Join(dir, segmentFile(2)), "ccc", "cxc")
	},
	"a byte in a sealed segment's middle line": func(t *testing.T, dir string) {
		rewrite(t, filepath.Join(dir, segmentFile(2)), "ddd", "dxd")
	},
	"a byte in a sealed segment's last line": func(t *testing.T, dir string) {
		rewrite(t, filepath.Join(dir, segmentFile(2)), "eee", "exe")
	},
	"a byte in a line between the live segment's first and last": func(t *testing.T, dir string) {
		rewrite(t, filepath.Join(dir, liveCopied(t, dir)), "ggg", "gxg")
	},
	"the manifest of another tenant":  manifestOf("t2", "p1", "log-a"),
	"the manifest of another project": manifestOf("t1", "p2", "log-a"),
	"the manifest of another log id":  manifestOf("t1", "p1", "log-b"),
}

// TestABackupChangedBeforeItsCheckIsRefusedAndRemoved: a copy that no longer
// holds what was read when it is opened to check it is refused and removed,
// whatever changed; with nothing changed the same backup succeeds.
func TestABackupChangedBeforeItsCheckIsRefusedAndRemoved(t *testing.T) {
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			dir := backedUpLog(t)
			dest := filepath.Join(t.TempDir(), "backup")
			onCopied(t, change)
			if _, err := Backup(dir, dest, 1<<10); !errors.Is(err, ErrCopy) {
				t.Errorf("Backup of a copy changed: %v, want ErrCopy", err)
			}
			if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the refused copy: %v, want it removed", err)
			}
		})
	}
	dir := backedUpLog(t)
	if _, err := Backup(dir, filepath.Join(t.TempDir(), "backup"), 1<<10); err != nil {
		t.Errorf("Backup with nothing changed: %v", err)
	}
}

// TestARestoreChangedBeforeItsCheckLeavesTheDirectoryAbsent: a restore whose
// copy no longer holds what the backup held when it is opened to check it is
// refused before the rename, so the directory stays absent and no copy is
// left beside it. Refused or not, the directory does not exist while its
// copy is checked.
func TestARestoreChangedBeforeItsCheckLeavesTheDirectoryAbsent(t *testing.T) {
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			src := backedUpLog(t)
			parent := t.TempDir()
			dir := filepath.Join(parent, "restored")
			onCopied(t, absentWhileChecked(dir, change))
			if _, err := restoreOf(src, dir); !errors.Is(err, ErrCopy) {
				t.Errorf("Restore of a copy changed: %v, want ErrCopy", err)
			}
			if names := dirNames(t, parent); len(names) != 0 {
				t.Errorf("the parent after a refused restore holds %q, want nothing", names)
			}
		})
	}
	src := backedUpLog(t)
	dir := filepath.Join(t.TempDir(), "restored")
	onCopied(t, absentWhileChecked(dir, func(*testing.T, string) {}))
	if _, err := restoreOf(src, dir); err != nil {
		t.Fatalf("Restore with nothing changed: %v", err)
	}
	for _, f := range []string{segmentFile(2), liveCopied(t, dir)} {
		if got, want := fileText(t, filepath.Join(dir, f)), fileText(t, filepath.Join(src, liveOr(f))); got != want {
			t.Errorf("the restored %s holds %q, want %q", f, got, want)
		}
	}
}

// liveCopied is the file of the copy in dir that holds the live segment's
// lines copied: the live file, or the segment a restore sealed them in.
func liveCopied(t *testing.T, dir string) string {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, segmentFile(3))); err == nil {
		return segmentFile(3)
	}
	return LiveName
}

// liveOr is the file of the log backedUpLog writes that holds what the file
// f of a copy holds.
func liveOr(f string) string {
	if f == segmentFile(3) {
		return LiveName
	}
	return f
}

// absentWhileChecked fails the test when the restore's directory dir exists
// once its copy is written, then runs change on the copy.
func absentWhileChecked(dir string, change func(*testing.T, string)) func(*testing.T, string) {
	return func(t *testing.T, copied string) {
		t.Helper()
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s while its copy %s is checked: %v, want it absent", dir, copied, err)
		}
		change(t, copied)
	}
}

// TestACopyInsideTheLogItCopiesIsRefused: a backup or a restore whose
// directory would be made in the log's own is refused and makes nothing
// there.
func TestACopyInsideTheLogItCopiesIsRefused(t *testing.T) {
	dir := backedUpLog(t)
	before := snapshot(t, dir)
	if _, err := Backup(dir, filepath.Join(dir, "backup"), 1<<10); !errors.Is(err, ErrTarget) {
		t.Errorf("Backup into the log: %v, want ErrTarget", err)
	}
	if _, err := restoreOf(dir, filepath.Join(dir, "restored")); !errors.Is(err, ErrTarget) {
		t.Errorf("Restore into the log: %v, want ErrTarget", err)
	}
	if after := snapshot(t, dir); !mapsEqual(before, after) {
		t.Errorf("the log after the refused copies:\n%v\nwas\n%v", after, before)
	}
}
