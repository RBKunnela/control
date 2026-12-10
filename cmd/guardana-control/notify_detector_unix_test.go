//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// TestNotifyDeliversAnAdmittedDetectorsAlert: notify reads a detector
// findings log as it reads supervise's, and hands the program the alert's
// own line from the log; the import report is no alert.
func TestNotifyDeliversAnAdmittedDetectorsAlert(t *testing.T) {
	it := newImportTree(t, nil)
	alert := it.heuristic("R1")
	if code, _, stderr := it.importBatch(t, it.batch(t, 1, alert)); code != exitOK {
		t.Fatalf("findings import: %d %q", code, stderr)
	}
	r := notifyRig{findings: it.findings, state: ntOwnerDir(t), record: ntOwnerDir(t)}
	status, stdout, stderr := r.notify(t, "ok", "--init")
	wantNotify(t, "a run over a detector findings log", status, stdout, stderr, exitOK,
		"helper-stdout\n1 delivered, 0 already delivered, 0 failed, 0 inform left\n")
	live, err := os.ReadFile(filepath.Join(it.findings, segmentlog.LiveName))
	if err != nil {
		t.Fatal(err)
	}
	line, _, _ := strings.Cut(string(live), "\n")
	if got := r.received(t); got != line+"\n" || !strings.Contains(got, alert.GetFinding().GetFindingId()) {
		t.Errorf("the program received %q, want the alert's line %q", got, line)
	}
}
