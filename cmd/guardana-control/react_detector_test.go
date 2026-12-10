package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/runs"
)

// TestAnAdmittedDetectorsFindingStopsNothing: a deterministic CONFIRMED
// finding naming the routed procedure, a rule supervise may stop on and an
// open run writes no stop, and is not looked up, when a detector other than
// the built-in one made it; the same finding of the built-in detector, and
// of no named detector, is the control that writes one.
func TestAnAdmittedDetectorsFindingStopsNothing(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pass := func(detectorID string, refuseLookup bool) *reactor {
		tr := newStopTree(t)
		plane, err := runs.OpenPlane(tr.runs)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = plane.Close() }()
		lookup := lookupRun(plane.Lookup)
		if refuseLookup {
			lookup = func(context.Context, string) (runs.Record, error) {
				t.Error("a detector's finding was looked up")
				return runs.Record{}, errors.New("no lookup")
			}
		}
		f := finding(1, tr.open, denial, confirmed)
		if detectorID != "" {
			f.Detector = &findingv1alpha1.DetectorRef{DetectorId: detectorID, Version: "1"}
		}
		r := newReactor(context.Background(), tr.parsed, tr.judged(t, now), lookup, tr.stops, clockAt(now))
		if err := r.each([]*findingv1alpha1.Record{{Record: &findingv1alpha1.Record_FindingRecord{FindingRecord: f}}}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := pass("acme-scan", true); r.skipped != 1 || r.stops+r.covered != 0 || len(r.unwritten) != 0 {
		t.Errorf("an admitted detector's finding: %d skipped, %d stops, %d covered, %q", r.skipped, r.stops, r.covered, r.unwritten)
	}
	for _, id := range []string{"supervise", ""} {
		if r := pass(id, false); r.stops != 1 {
			t.Errorf("the finding of detector %q wrote %d stops: %q", id, r.stops, r.unwritten)
		}
	}
}

// TestReactRefusesADetectorFindingsLog: react reads only supervise's log; a
// detector findings log is refused as a log of another kind and writes no
// stop.
func TestReactRefusesADetectorFindingsLog(t *testing.T) {
	tr := newStopTree(t)
	it := newImportTree(t, nil)
	if code, _, stderr := it.importBatch(t, it.batch(t, 1, it.heuristic("R1"))); code != exitOK {
		t.Fatalf("findings import: %d %q", code, stderr)
	}
	before := tr.listBytes(t)
	code, _, stderr := tr.react(t, it.findings, time.Now())
	if code != exitFail || !strings.Contains(stderr, recordlog.ErrLogKind.Error()) {
		t.Errorf("react over a detector findings log: %d %q", code, stderr)
	}
	if after := tr.listBytes(t); string(after) != string(before) {
		t.Error("react over a detector findings log changed the stop list")
	}
}
