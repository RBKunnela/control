//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/core/approval"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/holdjournal"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/segmentlog"
)

// The logs of a log id the damaged tree holds beside the trail, each of three
// writes in three segments, its live one ending in part of a line.
const (
	observationsDir = "observations"
	findingsDir     = "findings"
)

// markLedger writes a not-resumed mark of another request under binding into
// the ledger beside the journal in holds, as a plane's give-up does.
func markLedger(t *testing.T, holds string, binding approval.Binding) {
	t.Helper()
	journal, err := holdjournal.Open(holds)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := journal.Ledger()
	if err == nil {
		err = ledger.Settle(context.Background(), binding, "req-marked-1", "apr-marked-1", time.Now())
	}
	if err = errors.Join(err, journal.Close()); err != nil {
		t.Fatalf("marking the ledger: %v", err)
	}
}

// namedLogs writes an observation and a findings log under dir, each left
// with a torn last line.
func namedLogs(t *testing.T, dir string) {
	t.Helper()
	obs, findings := filepath.Join(dir, observationsDir), filepath.Join(dir, findingsDir)
	if err := errors.Join(threeSegmentObservationLog(t, obs).Close(), threeSegmentFindingsLog(t, findings).Close()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{obs, findings} {
		tearLastLine(t, filepath.Join(d, segmentlog.LiveName))
	}
}

// holdNamedLogs opens the observation and findings logs under dir as their
// writers do, which cuts each torn line, and leaves half a line in each
// again, as a writer between two appends.
func holdNamedLogs(t *testing.T, dir string) {
	t.Helper()
	obs, err := observelog.Open(observelog.Config{Dir: filepath.Join(dir, observationsDir), Tenant: "tenant-a", Project: "project-a"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = obs.Close() })
	findings, err := findinglog.Open(findinglog.Config{Dir: filepath.Join(dir, findingsDir), Tenant: "tenant-a", Project: "project-a"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = findings.Close() })
	for _, d := range []string{observationsDir, findingsDir} {
		tearLastLine(t, filepath.Join(dir, d, segmentlog.LiveName))
	}
}

// tearLastLine appends the first half of the file's last line to it, which
// is what a writer cut short leaves.
func tearLastLine(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(raw), "\n"), "\n")
	last := lines[len(lines)-1]
	appendTail(t, path, last[:len(last)/2])
}

// namedLogInspections are trail segments of the observation and findings
// logs, which reads a log of any kind.
func namedLogInspections(dir string) []inspection {
	var out []inspection
	for _, d := range []string{observationsDir, findingsDir} {
		out = append(out, inspection{
			args:           []string{"trail", "segments", filepath.Join(dir, d)},
			free:           []string{"segment=2 state=sealed lines=1", "segments sealed=2 pruned=0 dropped=0", "collector=none"},
			whileHeld:      []string{"segment=2 state=sealed lines=1", "collector=holds it"},
			whileSpoolFree: []string{"segment=2 state=sealed lines=1", "collector=holds it"},
			freeExit:       exitOK, heldExit: exitOK, spoolFreeExit: exitOK,
		})
	}
	return out
}

// logBackups is log backup of each log of segments in the damaged tree into
// a new directory under out, outside the tree: made with no writer at work,
// refused beside one.
func logBackups(tr tree, trailPath, out string) []inspection {
	var cases []inspection
	for _, dir := range []string{segmentsOf(trailPath), filepath.Join(tr.dir, observationsDir), filepath.Join(tr.dir, findingsDir)} {
		refused := []string{"log backup: ", "a writer holds the log"}
		cases = append(cases, inspection{
			args:           []string{"log", "backup", dir, filepath.Join(out, filepath.Base(dir))},
			free:           []string{" copied into ", " sealed="},
			whileHeld:      refused,
			whileSpoolFree: refused,
			freeExit:       exitOK, heldExit: exitFail, spoolFreeExit: exitFail,
		})
	}
	return cases
}
