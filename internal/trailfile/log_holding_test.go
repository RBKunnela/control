package trailfile

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence/evidencetest"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// TestAHoldingOfUnknownIsNeverReadAsFree: a live segment ending in a line
// part written, in a log whose lock no reader can ask, is neither read nor
// exported as one no writer holds; with the lock there and free, the same
// bytes read as unheld and export as a partial tail.
func TestAHoldingOfUnknownIsNeverReadAsFree(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	l := openTestLog(t, logConfig(dir))
	appendTo(t, l, event(1))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	appendLive(t, dir, partialTail)
	tailReadAsUnheld(t, dir)

	lock := filepath.Join(dir, segmentlog.LockName)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	if rep, err := ReadPath(dir, DefaultMaxLines); !errors.Is(err, recordlog.ErrHoldingUnknown) {
		t.Errorf("a read with the holding unknown: %+v, %v; want ErrHoldingUnknown", rep, err)
	}
	var out bytes.Buffer
	if _, err := ExportLog(dir, Query{Limit: 10}, &out); !errors.Is(err, recordlog.ErrHoldingUnknown) {
		t.Errorf("an export with the holding unknown: %v, want ErrHoldingUnknown\n%s", err, out.String())
	}
	if bytes.Contains(out.Bytes(), []byte(gapPartialTail)) {
		t.Errorf("the export reported the tail as a writer's leftovers:\n%s", out.String())
	}
}

// tailReadAsUnheld checks the log in dir, its lock free, reads and exports its
// partial tail as no writer's.
func tailReadAsUnheld(t *testing.T, dir string) {
	t.Helper()
	rep, err := ReadPath(dir, DefaultMaxLines)
	if err != nil || rep.Held || rep.Unread != int64(len(partialTail)) {
		t.Fatalf("with no writer: %+v, %v; want the tail read as unheld", rep, err)
	}
	var out bytes.Buffer
	tr, err := ExportLog(dir, Query{Limit: 10}, &out)
	if err != nil || tr.WriterHeld || tr.TailBytes != int64(len(partialTail)) || tr.Gaps != 1 ||
		!bytes.Contains(out.Bytes(), []byte(gapPartialTail)) {
		t.Fatalf("the export with no writer: %+v, %v\n%s\nwant the tail a partial-tail gap", tr, err, out.String())
	}
}

// TestARepeatWhoseSealedSegmentOthersMayWriteIsRefused: a sealed segment the
// group may write, its bytes untouched, is no longer one only the collector
// wrote, and a resend of its event is refused, failing the log.
func TestARepeatWhoseSealedSegmentOthersMayWriteIsRefused(t *testing.T) {
	l, dir := sealedLog(t)
	if err := os.Chmod(filepath.Join(dir, firstSegment), 0o620); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
	if err := l.Append(context.Background(), evidencetest.LinesOf(t, []*controlv1.Event{event(1)})); !errors.Is(err, recordlog.ErrFailed) ||
		!errors.Is(err, files.ErrMode) {
		t.Errorf("a resend of an event of a group-writable segment = %v, want ErrFailed naming the mode", err)
	}
	if err := l.Append(context.Background(), evidencetest.LinesOf(t, []*controlv1.Event{event(9)})); !errors.Is(err, recordlog.ErrFailed) {
		t.Errorf("a new event after the refused resend = %v, want ErrFailed", err)
	}
}

// TestAnUnlinkedDirectoryLockLeavesALiveWritersTailHeld: with segments.lock
// unlinked under a running collector, its partial line is still a line being
// written, never a gap.
func TestAnUnlinkedDirectoryLockLeavesALiveWritersTailHeld(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	l := openTestLog(t, logConfig(dir))
	appendTo(t, l, event(1))
	appendLive(t, dir, partialTail)
	if err := os.Remove(filepath.Join(dir, segmentlog.LockName)); err != nil {
		t.Fatal(err)
	}
	rep, err := ReadPath(dir, DefaultMaxLines)
	if err != nil || !rep.Held {
		t.Errorf("trail: held=%v err=%v, want held", rep.Held, err)
	}
	var out bytes.Buffer
	tr, err := ExportLog(dir, Query{Limit: 10}, &out)
	if err != nil || !tr.WriterHeld || bytes.Contains(out.Bytes(), []byte(gapPartialTail)) {
		t.Errorf("export: writer_held=%v err=%v gap=%v, want held and no partial_tail gap", tr.WriterHeld, err,
			bytes.Contains(out.Bytes(), []byte(gapPartialTail)))
	}
}
