package findinglog

import (
	"context"
	"errors"
	"fmt"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/recordlog"
	"google.golang.org/protobuf/proto"
)

// ErrHeld is an import one of whose findings the log holds already, under
// its id and verdict, with the same content or another. Nothing of it is
// written: an import appends every finding of its batch or none.
const ErrHeld Error = "findinglog: the log holds a finding of the import under its id and verdict"

// Import appends every finding of one batch, then report, in one append that
// is durable before Import returns; the report is the commit point. The
// report written is a copy of report with findings_written set to the
// number of findings.
//
// It refuses the whole call, writing nothing: on a log supervision writes,
// or for a finding or a report a detector findings log will not write, as
// ErrRecord; for a finding of another detector or descriptor than the
// report's, or a batch sequence not above the last the log holds of the
// detector, as ErrRecord; for a finding whose id and verdict the log or an
// earlier one of findings holds, as ErrHeld, with the Result counting each
// such finding; for a record of another tenant or project than the log, as
// ErrBinding; and for an append past the log's byte bound as
// recordlog.ErrBudget. A log whose live segment changed under it, or that a
// seal left part way, refuses this import and every later one.
func (l *Log) Import(ctx context.Context, findings []*findingv1alpha1.FindingRecord, report *findingv1alpha1.ImportReport) (Result, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.rl == nil:
		return Result{}, ErrClosed
	case l.failed != nil:
		return Result{}, l.failed
	case l.kind != kindDetector:
		return Result{}, fmt.Errorf("%w: an import into the log supervision writes", ErrRecord)
	case report == nil:
		return Result{}, fmt.Errorf("%w: no report", ErrRecord)
	}
	if err := l.ofReport(findings, report); err != nil {
		return Result{}, err
	}
	b, err := l.keys.fresh(l.kind, findings)
	if err != nil {
		return Result{}, err
	}
	if b.found.Duplicates > 0 || len(b.found.Conflicts) > 0 {
		return b.found, fmt.Errorf("%w: %d duplicate(s), %d conflict(s)", ErrHeld, b.found.Duplicates, len(b.found.Conflicts))
	}
	r := proto.CloneOf(report)
	r.FindingsWritten = uint64(b.found.Written) //nolint:gosec // G115: a count is never negative
	line, err := marshalLineIn(l.kind, &findingv1alpha1.Record{Record: &findingv1alpha1.Record_ImportReport{ImportReport: r}})
	if err != nil {
		return Result{}, fmt.Errorf("%w: the report: %w", ErrRecord, err)
	}
	if err := l.rl.Append(ctx, append(b.lines, line...)); err != nil {
		if errors.Is(err, recordlog.ErrFailed) {
			l.failed = err
		}
		return Result{}, err
	}
	l.keys.add(b.added)
	l.imports[r.GetDetectorId()] = r
	return b.found, nil
}

// ofReport refuses an import whose findings are not all of the report's
// tenant, project, detector and descriptor, whose records are of another
// tenant or project than the log, or whose batch sequence is not above the
// last the log holds of its detector.
func (l *Log) ofReport(findings []*findingv1alpha1.FindingRecord, report *findingv1alpha1.ImportReport) error {
	for i, f := range findings {
		d := f.GetDetector()
		switch {
		case l.bound.refuses(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_FindingRecord{FindingRecord: f}}):
			return fmt.Errorf("%w: finding %d of the import", ErrBinding, i)
		case d.GetDetectorId() != report.GetDetectorId() || d.GetDescriptorDigest() != report.GetDescriptorDigest():
			return fmt.Errorf("%w: finding %d of the import is not of the report's detector and descriptor", ErrRecord, i)
		}
	}
	if l.bound.refuses(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_ImportReport{ImportReport: report}}) {
		return fmt.Errorf("%w: the report of the import", ErrBinding)
	}
	if last, ok := l.imports[report.GetDetectorId()]; ok && report.GetBatchSequence() <= last.GetBatchSequence() {
		return fmt.Errorf("%w: batch sequence %d, and the log holds the detector's batch %d", ErrRecord, report.GetBatchSequence(), last.GetBatchSequence())
	}
	return nil
}

// LastImport is a copy of the last import report the log's segments not
// pruned hold of the detector, and false when they hold none.
func (l *Log) LastImport(detectorID string) (*findingv1alpha1.ImportReport, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.imports[detectorID]
	if !ok {
		return nil, false
	}
	return proto.CloneOf(r), true
}
