package checkpointlog

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/segmentlog"
)

// backUpAndRestore backs up the checkpoint log beside dir and restores the
// backup beside a new directory, which it returns with the backup's path.
func backUpAndRestore(t *testing.T, dir string) (string, string) {
	t.Helper()
	bak := filepath.Join(t.TempDir(), "bak")
	if _, err := segmentlog.Backup(DirOf(dir), bak, evidence.MaxLineBytes); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	restored := spoolDir(t)
	if _, err := segmentlog.Restore(bak, DirOf(restored), evidence.MaxLineBytes, func() time.Time { return t0 }); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	return restored, bak
}

// TestABackedUpCheckpointLogKeepsItsPruneRecord: a backup of a pruned
// checkpoint log holds its prune record byte for byte, and so does the log
// restored from it, which answers a resend of a pruned checkpoint as pruned.
func TestABackedUpCheckpointLogKeepsItsPruneRecord(t *testing.T) {
	dir, a, _ := prunableLog(t)
	pruneThrough(t, dir, 2)
	want, err := os.ReadFile(filepath.Join(DirOf(dir), segmentlog.SideFile))
	if err != nil {
		t.Fatal(err)
	}
	restored, bak := backUpAndRestore(t, dir)
	for name, path := range map[string]string{"the backup": bak, "the restored log": DirOf(restored)} {
		if got, err := os.ReadFile(filepath.Join(path, segmentlog.SideFile)); err != nil || !bytes.Equal(got, want) { //nolint:gosec // G304: a test's own temporary file
			t.Errorf("%s's prune record = %q, %v; want %q", name, got, err, want)
		}
	}
	l := openAt(t, restored, collectorOf(planeA))
	defer func() { _ = l.Close() }()
	if got, err := l.Keep(t.Context(), a[0]); err != nil || got != KeptPruned {
		t.Errorf("plane-a's pruned first after a restore: Keep = %v, %v; want pruned", got, err)
	}
}

// TestACheckpointLogNeverPrunedBacksUpWithoutAPruneRecord: a log with no
// prune record backs up and restores without one, holding its lines.
func TestACheckpointLogNeverPrunedBacksUpWithoutAPruneRecord(t *testing.T) {
	dir, a, _ := prunableLog(t)
	restored, bak := backUpAndRestore(t, dir)
	for _, path := range []string{bak, DirOf(restored)} {
		if _, err := os.Lstat(filepath.Join(path, segmentlog.SideFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s holds a prune record: %v", path, err)
		}
	}
	l := openAt(t, restored, collectorOf(planeA))
	defer func() { _ = l.Close() }()
	if got, err := l.Keep(t.Context(), a[0]); err != nil || got != KeptDuplicate {
		t.Errorf("plane-a's first after a restore: Keep = %v, %v; want a duplicate", got, err)
	}
}
