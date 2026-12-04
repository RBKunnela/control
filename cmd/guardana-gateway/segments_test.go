package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence/evidencetest"
	"github.com/guardana/control/internal/segmentlog"
	"github.com/guardana/control/internal/trailfile"
)

// TestTrailSegmentsPrintsTheLogsStats: the counts and the bounds a reader
// knows are printed, and those only the collector knows say unknown; a log
// whose holding cannot be asked exits 1 and prints nothing.
func TestTrailSegmentsPrintsTheLogsStats(t *testing.T) {
	dir := prunedLog(t)
	status, stdout, stderr := trailCommand(t, "segments", dir)
	for _, want := range []string{
		"segments sealed=1 pruned=1 dropped=0 most=10000\n",
		"kind=segments max_line_bytes=786432 segment_bytes=unknown max_bytes=unknown budget_refusals=unknown\n",
		"collector=none\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("trail segments printed\n%s\nwithout %q", stdout, want)
		}
	}
	if status != exitOK || stderr != "" {
		t.Fatalf("trail segments: %d, %q", status, stderr)
	}

	lock := filepath.Join(dir, segmentlog.LockName)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr = trailCommand(t, "segments", dir)
	if status != exitFail || stdout != "" || !strings.Contains(stderr, "unknown") {
		t.Errorf("trail segments with the holding unknown: %d, %q, %q; want exit %d naming it unknown", status, stdout, stderr, exitFail)
	}
}

// prunedLog is a closed log of three segments, the first pruned, the second
// sealed and the third live.
func prunedLog(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	l, err := trailfile.OpenLog(trailfile.LogConfig{Dir: dir, Tenant: "t1", Project: "p1", SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range trailOf("a", kProposed, kDecided, kStarted) {
		if err := l.Append(context.Background(), evidencetest.LinesOf(t, []*controlv1.Event{ev})); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Prune(1); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}
