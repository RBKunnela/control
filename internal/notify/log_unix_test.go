//go:build unix

package notify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/segmentlog"
)

// writeSealed appends one write of each finding to the rig's log, each in a
// segment of its own: the segment bound seals the live one at every write.
func (r rig) writeSealed(t *testing.T, findings ...*findingv1alpha1.FindingRecord) {
	t.Helper()
	c := r.config()
	c.SegmentBytes, c.MaxBytes = 1, 1<<20
	l, err := findinglog.Open(c)
	mustDo(t, err)
	t.Cleanup(func() { _ = l.Close() })
	for _, f := range findings {
		if _, err := l.Write(t.Context(), []*findingv1alpha1.FindingRecord{f}, report()); err != nil {
			t.Fatal(err)
		}
	}
	mustDo(t, l.Close())
}

// TestARunReadsALogOfSegmentsAndStatesWhatWasPruned: a log of three
// segments is delivered whole; once its first segment is pruned the state
// still names the log, by its id, and the run counts the segment pruned.
func TestARunReadsALogOfSegmentsAndStatesWhatWasPruned(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert), finding(idC, confirmed, alert))
	s := r.run(t, r.options(true))
	wantSummary(t, s, 3, 0, 0, 0)
	if s.Pruned != 0 {
		t.Errorf("a log nothing was pruned of: %s", describe(s))
	}
	if _, err := segmentlog.Prune(r.findings, 1, findinglog.MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	s = r.run(t, r.options(false))
	wantSummary(t, s, 0, 2, 0, 0)
	if s.Pruned != 1 {
		t.Errorf("after the prune: %s, want 1 segment pruned", describe(s))
	}
}

// TestAnAlertOfAPrunedSegmentIsNotDelivered: the first segment is pruned
// before any run, so its alert is never read; the run delivers the others
// and says one segment is gone.
func TestAnAlertOfAPrunedSegmentIsNotDelivered(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert), finding(idC, confirmed, alert))
	if _, err := segmentlog.Prune(r.findings, 1, findinglog.MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	s := r.run(t, r.options(true))
	wantSummary(t, s, 2, 0, 0, 0)
	got := r.received(t)
	if s.Pruned != 1 || strings.Contains(got, idA) || !strings.Contains(got, idB) || !strings.Contains(got, idC) {
		t.Errorf("a run over a pruned log: %s, handing %q; want B and C and one segment pruned", describe(s), got)
	}
}

// TestARunReadsTheSingleFile: a single-file log, read and never written, is
// delivered, its state bound to its first line, and a log of segments in
// another directory is another log to that state.
func TestARunReadsTheSingleFile(t *testing.T) {
	r := rig{findings: ownerDir(t), state: ownerDir(t), record: t.TempDir()}
	writeSingle(t, r.findings, idA)
	wantSummary(t, r.run(t, r.options(true)), 1, 0, 0, 0)
	segments := newRig(t)
	segments.write(t, finding(idB, confirmed, alert))
	o := r.options(false)
	o.FindingsDir = segments.findings
	_, err := Run(t.Context(), o)
	wantIs(t, "a log of segments to a state of the single file", err, ErrOtherLog)
}

// writeSingle writes in dir the single-file log of one supervision that
// found id.
func writeSingle(t *testing.T, dir, id string) {
	t.Helper()
	var body []byte
	for _, rec := range []*findingv1alpha1.Record{
		{Record: &findingv1alpha1.Record_LogHeader{LogHeader: &findingv1alpha1.LogHeader{SchemaVersion: "0.2", LogId: "log-" + id[4:]}}},
		{Record: &findingv1alpha1.Record_FindingRecord{FindingRecord: finding(id, confirmed, alert)}},
		{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: withWritten(report(), 1)}},
	} {
		line, err := findinglog.Line(rec)
		mustDo(t, err)
		body = append(append(body, line...), '\n')
	}
	mustDo(t, os.WriteFile(filepath.Join(dir, findinglog.FileName), body, 0o600))
}

func withWritten(r *findingv1alpha1.SuperviseReport, n uint64) *findingv1alpha1.SuperviseReport {
	r.FindingsWritten = n
	return r
}
