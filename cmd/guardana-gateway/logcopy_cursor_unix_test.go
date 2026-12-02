//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// unsealed is a segment bound no write of these cases reaches.
const unsealed = 1 << 16

// TestACursorPastTheBackupInItsLiveSegmentIsRefused: for each kind, a log
// whose one segment is live at the backup is written once more and read to
// its end. Once the backup is restored and written once, with a record as
// long as the one the restore lost, the cursor at the old log's end is
// refused as past the end of the segment the restore sealed, never read as
// a position in the restored log.
func TestACursorPastTheBackupInItsLiveSegmentIsRefused(t *testing.T) {
	for _, k := range copiedKinds() {
		t.Run(k.name, func(t *testing.T) {
			base := t.TempDir()
			dir, backup, restored := filepath.Join(base, "log"), filepath.Join(base, "backup"), filepath.Join(base, "restored")
			writeEach(t, k, dir, unsealed, 1)
			mustRun(t, "log", "backup", dir, backup)
			writeEach(t, k, dir, unsealed, 7)
			atEnd := exportToEnd(t, k, dir)
			mustRun(t, "log", "restore", backup, restored)
			writeEach(t, k, restored, unsealed, 8)
			if _, _, _, err := k.export(restored, atEnd); !errors.Is(err, k.pastEnd) {
				t.Errorf("an export of the restored log after the old log's end: %v, want %v", err, k.pastEnd)
			}
		})
	}
}

// TestACursorIntoASegmentSealedOrMadeAfterTheBackupIsRefused: for each kind,
// a log whose one segment is live at the backup takes the next write in it
// and has it sealed by the one after, in a second segment. Once the backup is
// restored and written once, a cursor at the end of the segment sealed after
// the backup is refused as past the end of what the restore sealed, and one
// in the segment made after the backup as of another file.
func TestACursorIntoASegmentSealedOrMadeAfterTheBackupIsRefused(t *testing.T) {
	for _, k := range copiedKinds() {
		t.Run(k.name, func(t *testing.T) {
			base := t.TempDir()
			dir, backup, restored := filepath.Join(base, "log"), filepath.Join(base, "backup"), filepath.Join(base, "restored")
			writeEach(t, k, dir, unsealed, 1)
			mustRun(t, "log", "backup", dir, backup)
			// Record 2 is as long as record 1, so it fills the segment and
			// record 3 seals it first.
			writeEach(t, k, dir, 2*liveBytes(t, dir), 2, 3)
			sealedAfter, _, _, err := k.export(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			madeAfter := exportToEnd(t, k, dir)
			mustRun(t, "log", "restore", backup, restored)
			writeEach(t, k, restored, unsealed, 9)
			if _, _, _, err := k.export(restored, sealedAfter); !errors.Is(err, k.pastEnd) {
				t.Errorf("an export after the end of the segment sealed after the backup: %v, want %v", err, k.pastEnd)
			}
			if _, _, _, err := k.export(restored, madeAfter); !errors.Is(err, k.otherFile) {
				t.Errorf("an export after a cursor in a segment made after the backup: %v, want %v", err, k.otherFile)
			}
		})
	}
}

// TestACursorPastABackupWhoseLiveSegmentWasEmptyIsRefused: for each kind, a
// log restored from a backup is backed up again with its live segment empty,
// written once and read to its end. Once that backup is restored and written
// once with another record, the cursor at the old log's end is refused as of
// another file: its live segment begins with another line.
func TestACursorPastABackupWhoseLiveSegmentWasEmptyIsRefused(t *testing.T) {
	for _, k := range copiedKinds() {
		t.Run(k.name, func(t *testing.T) {
			base := t.TempDir()
			dir, first, sealed := filepath.Join(base, "log"), filepath.Join(base, "first"), filepath.Join(base, "sealed")
			empty, restored := filepath.Join(base, "empty"), filepath.Join(base, "restored")
			writeEach(t, k, dir, unsealed, 1)
			mustRun(t, "log", "backup", dir, first)
			mustRun(t, "log", "restore", first, sealed)
			mustRun(t, "log", "backup", sealed, empty)
			writeEach(t, k, sealed, unsealed, 7)
			atEnd := exportToEnd(t, k, sealed)
			mustRun(t, "log", "restore", empty, restored)
			writeEach(t, k, restored, unsealed, 8)
			if _, _, _, err := k.export(restored, atEnd); !errors.Is(err, k.otherFile) {
				t.Errorf("an export of the restored log after the old log's end: %v, want %v", err, k.otherFile)
			}
		})
	}
}

// writeEach opens a log of kind k in dir, sealing a segment once it holds
// segmentBytes, writes each record and closes it.
func writeEach(t *testing.T, k copiedKind, dir string, segmentBytes int64, records ...int) {
	t.Helper()
	write, closeLog := k.open(t, dir, segmentBytes)
	for _, i := range records {
		if !write(i) {
			t.Fatalf("record %d was not written to %s", i, dir)
		}
	}
	closeLog()
}

// liveBytes is the size of the live segment of the log in dir.
func liveBytes(t *testing.T, dir string) int64 {
	t.Helper()
	info, err := os.Stat(filepath.Join(dir, segmentlog.LiveName))
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}
