//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/evidence/evidencetest"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/observelog"
	"github.com/guardana/control/internal/trailfile"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// copiedKind is one kind of log a backup copies: its writer, opened on a
// directory with a segment sealed once it holds segmentBytes, which writes
// record i and says whether it appended it; an export of one segment after a
// cursor, returning the next cursor, whether the log's end was reached and
// the header line; the export's refusals of a cursor of another file and of
// one past the end; and the ids of the records the log holds, in order.
type copiedKind struct {
	name      string
	open      func(t *testing.T, dir string, segmentBytes int64) (write func(i int) bool, closeLog func())
	export    func(dir, after string) (next string, end bool, header string, err error)
	otherFile error
	pastEnd   error
	ids       func(t *testing.T, dir string) []string
}

func copiedKinds() []copiedKind {
	return []copiedKind{
		{"trail", openTrailKind, exportTrailKind, trailfile.ErrCursorOtherFile, trailfile.ErrCursorPastEnd, trailIDs},
		{"observations", openObservationKind, exportObservationKind, observelog.ErrCursorOtherFile, observelog.ErrCursorPastEnd, observationIDs},
		{"findings", openFindingKind, exportFindingKind, findinglog.ErrCursorOtherLog, findinglog.ErrCursorPastEnd, findingIDs},
		{"detector-findings", openDetectorKind, exportFindingKind, findinglog.ErrCursorOtherLog, findinglog.ErrCursorPastEnd, detectorFindingIDs},
	}
}

// TestARestoredLogKeepsTheRulesOfTheLogBackedUp: for each kind, a log of
// three writes, its first segment pruned, is backed up, then written twice
// more. Once the backup is restored into a new directory, a cursor taken
// after the backup is refused as of another file while one taken at the
// backup is read, the export names the pruned segment, a record the backup
// holds is not written again, and one written after the backup, which the
// restore lost, is written once.
func TestARestoredLogKeepsTheRulesOfTheLogBackedUp(t *testing.T) {
	for _, k := range copiedKinds() {
		t.Run(k.name, func(t *testing.T) {
			restored, atBackup, afterBackup := restoredAfterTwoMore(t, k)
			if _, _, _, err := k.export(restored, afterBackup); !errors.Is(err, k.otherFile) {
				t.Errorf("an export of the restored log after a cursor taken after the backup: %v, want %v", err, k.otherFile)
			}
			if _, _, _, err := k.export(restored, atBackup); err != nil {
				t.Errorf("an export of the restored log after the cursor taken at the backup: %v", err)
			}
			if _, _, header, err := k.export(restored, ""); err != nil || !strings.Contains(header, `"pruned_before":1`) {
				t.Errorf("the restored log's first export: header %s, %v; want pruned_before 1", header, err)
			}

			write, closeLog := k.open(t, restored, 1)
			if write(2) {
				t.Error("record 2, which the backup holds, was written again")
			}
			if !write(4) {
				t.Error("record 4, which the restore lost, was not written")
			}
			if write(4) {
				t.Error("record 4 was written twice")
			}
			closeLog()
			if got, want := k.ids(t, restored), []string{kindID(k.name, 2), kindID(k.name, 3), kindID(k.name, 4)}; !slices.Equal(got, want) {
				t.Errorf("the restored log holds %q, want %q", got, want)
			}
		})
	}
}

// restoredAfterTwoMore writes records 1 to 3 to a log of kind k, prunes its
// first segment and backs it up, writes records 4 and 5, then restores the
// backup into a new directory. It returns that directory and the cursors at
// the end of the log at the backup and after the two writes.
func restoredAfterTwoMore(t *testing.T, k copiedKind) (restored, atBackup, afterBackup string) {
	t.Helper()
	base := t.TempDir()
	dir, backup := filepath.Join(base, "log"), filepath.Join(base, "backup")
	restored = filepath.Join(base, "restored")
	write, closeLog := k.open(t, dir, 1)
	for i := 1; i <= 3; i++ {
		write(i)
	}
	closeLog()
	mustRun(t, "prune", "--through", "1", dir)
	atBackup = exportToEnd(t, k, dir)
	mustRun(t, "log", "backup", dir, backup)
	write, closeLog = k.open(t, dir, 1)
	write(4)
	write(5)
	closeLog()
	afterBackup = exportToEnd(t, k, dir)
	mustRun(t, "log", "restore", backup, restored)
	return restored, atBackup, afterBackup
}

// mustRun runs the gateway command args and fails the test unless it exits 0.
func mustRun(t *testing.T, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if status := run(context.Background(), args, &stdout, &stderr); status != exitOK {
		t.Fatalf("%q: %d, %q", args, status, stderr.String())
	}
}

// exportToEnd exports the log in dir a segment at a time from its start and
// returns the cursor where the end was reached.
func exportToEnd(t *testing.T, k copiedKind, dir string) string {
	t.Helper()
	after := ""
	for range 10 {
		next, end, _, err := k.export(dir, after)
		if err != nil {
			t.Fatalf("exporting %s after %q: %v", dir, after, err)
		}
		if after = next; end {
			return after
		}
	}
	t.Fatalf("the export of %s did not reach its end in ten segments", dir)
	return ""
}

// kindID is the id record i carries in a log of kind.
func kindID(kind string, i int) string {
	switch kind {
	case "trail":
		return fmt.Sprintf("request-%d", i)
	case "observations":
		return observe.ObservationID("tenant-a", "project-a", "agent-runtime", copiedTrace, copiedSpan(i))
	case "detector-findings":
		return detector.ID("acme-scan", "tenant-a", "project-a", copiedRun, fmt.Sprintf("rule-%d", i), "1", []string{"req-1"})
	}
	return fmt.Sprintf("fnd-%032x", i)
}

func firstLine(out []byte) string {
	line, _, _ := strings.Cut(string(out), "\n")
	return line
}

func openTrailKind(t *testing.T, dir string, segmentBytes int64) (func(int) bool, func()) {
	t.Helper()
	l, err := trailfile.OpenLog(trailfile.LogConfig{Dir: dir, Tenant: "t1", Project: "p1", SegmentBytes: segmentBytes, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	write := func(i int) bool {
		before := l.Manifest().Retained
		if err := l.Append(context.Background(), evidencetest.LinesOf(t, trailOf(kindID("trail", i), kProposed))); err != nil {
			t.Fatal(err)
		}
		return l.Manifest().Retained != before
	}
	return write, func() {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func exportTrailKind(dir, after string) (string, bool, string, error) {
	var out bytes.Buffer
	tr, err := trailfile.ExportPath(dir, trailfile.Query{After: after, Limit: 100}, &out)
	return tr.NextCursor, tr.EndReached, firstLine(out.Bytes()), err
}

func trailIDs(t *testing.T, dir string) []string {
	t.Helper()
	rep, err := trailfile.ReadPath(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tr := range rep.Trails {
		for range tr.Events {
			out = append(out, tr.RequestID)
		}
	}
	return out
}

const copiedTrace = "4bf92f3577b34da6a3ce929d0e0e4736"

func copiedSpan(i int) string { return fmt.Sprintf("%016x", i) }

func openObservationKind(t *testing.T, dir string, segmentBytes int64) (func(int) bool, func()) {
	t.Helper()
	l, err := observelog.Open(observelog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a", SegmentBytes: segmentBytes, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	at := timestamppb.New(time.Unix(1_800_000_000, 0))
	write := func(i int) bool {
		obs := &observev1.Observation{
			SchemaVersion: "0.1", ObservationId: kindID("observations", i), TenantId: "tenant-a", ProjectId: "project-a",
			Source:    &observev1.SourceRef{SourceId: "agent-runtime", DescriptorSha256: "d1", Trust: observev1.Trust_TRUST_SELF_REPORTED},
			EventTime: at, ReceivedTime: at, Stage: observev1.Stage_STAGE_COMPLETED,
			Subject:     &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_TOOL, Name: "orders.read", Operation: "execute_tool"},
			Outcome:     &observev1.Outcome{Status: observev1.Status_STATUS_OK},
			Correlation: &observev1.Correlation{Basis: observev1.Basis_BASIS_NONE, TraceId: copiedTrace, SpanId: copiedSpan(i)},
		}
		w, err := l.Write(context.Background(), []*observev1.Observation{obs}, &observev1.ImportReport{SchemaVersion: "0.1",
			TenantId: "tenant-a", ProjectId: "project-a", Source: &observev1.SourceRef{SourceId: "agent-runtime", DescriptorSha256: "d1"},
			ReceivedTime: at, Counts: &observev1.ImportCounts{Read: 1}})
		if err != nil {
			t.Fatal(err)
		}
		return w.Observations == 1
	}
	return write, func() {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func exportObservationKind(dir, after string) (string, bool, string, error) {
	var out bytes.Buffer
	tr, err := observelog.ExportPath(dir, observelog.Query{After: after, Limit: 100}, &out)
	return tr.NextCursor, tr.EndReached, firstLine(out.Bytes()), err
}

func observationIDs(t *testing.T, dir string) []string {
	t.Helper()
	read, err := observelog.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range read.Records {
		if o := r.GetObservation(); o != nil {
			out = append(out, o.GetObservationId())
		}
	}
	return out
}

func openFindingKind(t *testing.T, dir string, segmentBytes int64) (func(int) bool, func()) {
	t.Helper()
	l, err := findinglog.Open(findinglog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a", SegmentBytes: segmentBytes, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	const run = "run-00112233445566778899aabbccddeeff"
	procedure := &findingv1alpha1.ProcedureRef{ProcedureId: "refund", Version: "1", Digest: strings.Repeat("a", 64)}
	write := func(i int) bool {
		f := &findingv1alpha1.FindingRecord{SchemaVersion: "0.1", TenantId: "tenant-a", ProjectId: "project-a", Procedure: procedure,
			Escalation: findingv1alpha1.Escalation_ESCALATION_ALERT,
			Refs: []*findingv1alpha1.Reference{{Ref: &findingv1alpha1.Reference_Event{Event: &findingv1alpha1.EventRef{EventId: "evt-1",
				RequestId: "req-1"}}}},
			Finding: &controlv1.Finding{FindingId: kindID("findings", i), RuleId: "repeated_denial", RuleVersion: "1",
				Severity: controlv1.FindingSeverity_FINDING_SEVERITY_HIGH, Verdict: controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED,
				RunId: run, Source: controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC}}
		res, err := l.Write(context.Background(), []*findingv1alpha1.FindingRecord{f}, &findingv1alpha1.SuperviseReport{
			SchemaVersion: "0.1", TenantId: "tenant-a", ProjectId: "project-a", RunId: run,
			Read: &findingv1alpha1.ReadCounts{EventsTaken: 1}, Procedure: procedure})
		if err != nil {
			t.Fatal(err)
		}
		return res.Written == 1
	}
	return write, func() {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func exportFindingKind(dir, after string) (string, bool, string, error) {
	var out bytes.Buffer
	tr, err := findinglog.ExportDir(dir, findinglog.ExportQuery{After: after, Limit: 100}, &out)
	return tr.NextCursor, tr.EndReached, firstLine(out.Bytes()), err
}

func findingIDs(t *testing.T, dir string) []string {
	t.Helper()
	read, err := findinglog.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range read.Records {
		if f := r.GetFindingRecord(); f != nil {
			out = append(out, f.GetFinding().GetFindingId())
		}
	}
	return out
}

const (
	copiedRun        = "run-00112233445566778899aabbccddeeff"
	copiedDescriptor = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	copiedPack       = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// openDetectorKind opens a detector findings log whose write i imports one
// finding of detector acme-scan as the batch after the log's last.
func openDetectorKind(t *testing.T, dir string, segmentBytes int64) (func(int) bool, func()) {
	t.Helper()
	l, err := findinglog.OpenDetector(findinglog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a", SegmentBytes: segmentBytes, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	write := func(i int) bool {
		rule := fmt.Sprintf("rule-%d", i)
		f := &findingv1alpha1.FindingRecord{SchemaVersion: "0.4", TenantId: "tenant-a", ProjectId: "project-a",
			Escalation: findingv1alpha1.Escalation_ESCALATION_ALERT,
			Refs: []*findingv1alpha1.Reference{{Ref: &findingv1alpha1.Reference_Event{Event: &findingv1alpha1.EventRef{EventId: "evt-1",
				RequestId: "req-1", RunId: copiedRun}}}},
			Detector: &findingv1alpha1.DetectorRef{DetectorId: "acme-scan", Version: "1", DescriptorDigest: copiedDescriptor,
				RulePack: &findingv1alpha1.RulePackRef{PackId: "acme-rules", Version: "1", Digest: copiedPack}},
			Anchor: []string{"req-1"},
			Finding: &controlv1.Finding{FindingId: kindID("detector-findings", i), RuleId: rule, RuleVersion: "1",
				Severity: controlv1.FindingSeverity_FINDING_SEVERITY_HIGH, Verdict: controlv1.FindingVerdict_FINDING_VERDICT_SUSPECTED,
				RunId: copiedRun, Source: controlv1.FindingSource_FINDING_SOURCE_HEURISTIC}}
		var seq int64 = 1
		if last, ok := l.LastImport("acme-scan"); ok {
			seq = last.GetBatchSequence() + 1
		}
		res, err := l.Import(context.Background(), []*findingv1alpha1.FindingRecord{f}, &findingv1alpha1.ImportReport{
			SchemaVersion: "0.4", TenantId: "tenant-a", ProjectId: "project-a", DetectorId: "acme-scan",
			DescriptorDigest: copiedDescriptor, DescriptorSerial: 1, BatchSequence: seq, BatchDigest: copiedPack,
			ImportedAt: timestamppb.New(time.Unix(1_800_000_000, 0))})
		if errors.Is(err, findinglog.ErrHeld) {
			return false
		}
		if err != nil {
			t.Fatal(err)
		}
		return res.Written == 1
	}
	return write, func() {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func detectorFindingIDs(t *testing.T, dir string) []string {
	t.Helper()
	read, err := findinglog.ReadDetectorLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range read.Records {
		if f := r.GetFindingRecord(); f != nil {
			out = append(out, f.GetFinding().GetFindingId())
		}
	}
	return out
}
