//go:build unix

package findinglog

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/recordlog"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const batchDigest = "sha256:4444444444444444444444444444444444444444444444444444444444444444"

// importReport is the report of batch seq of outside04's detector, before
// the log sets its findings written.
func importReport(seq int64) *findingv1alpha1.ImportReport {
	return &findingv1alpha1.ImportReport{SchemaVersion: "0.4", TenantId: "tenant-a", ProjectId: "project-a", DetectorId: "acme-scan",
		DescriptorDigest: descriptorDigest, DescriptorSerial: 3, BatchSequence: seq, BatchDigest: batchDigest,
		ImportedAt: &timestamppb.Timestamp{Seconds: 1796212800}}
}

func importRecord(r *findingv1alpha1.ImportReport) *findingv1alpha1.Record {
	return &findingv1alpha1.Record{Record: &findingv1alpha1.Record_ImportReport{ImportReport: r}}
}

// writtenImport is importReport(1) as the log writes it after n findings.
func writtenImport(n uint64) *findingv1alpha1.Record {
	r := importReport(1)
	r.FindingsWritten = n
	return importRecord(r)
}

// outsideAt is outside04 for rule, a finding of its own id.
func outsideAt(rule string) *findingv1alpha1.FindingRecord {
	return change04(outside04(controlv1.FindingSource_FINDING_SOURCE_HEURISTIC), func(f *findingv1alpha1.FindingRecord) {
		f.Finding.RuleId = rule
		f.Finding.FindingId = detector.ID("acme-scan", "tenant-a", "project-a", runID, rule, "1", f.Anchor)
	})
}

func openDetectorLog(t *testing.T, dir string) *Log {
	t.Helper()
	l, err := OpenDetector(cfg(dir))
	if err != nil {
		t.Fatalf("OpenDetector = %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// detectorLine is the writer's line for r in a detector findings log.
func detectorLine(t testing.TB, r *findingv1alpha1.Record) string {
	t.Helper()
	b, err := marshalLineIn(kindDetector, r)
	mustDo(t, err)
	return string(b)
}

// TestAnImportAppendsItsBatchClosedByItsReport: every finding of the batch
// is appended, then the report with the count, and both the reader of the
// detector log and a reopen see them; the reopen knows the detector's last
// batch.
func TestAnImportAppendsItsBatchClosedByItsReport(t *testing.T) {
	dir := logDir(t)
	l := openDetectorLog(t, dir)
	got, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1"), outsideAt("R2")}, importReport(1))
	if err != nil || got.Written != 2 {
		t.Fatalf("Import = %+v, %v; want 2 written", got, err)
	}
	mustDo(t, l.Close())
	c, err := ReadDetectorLog(dir)
	mustDo(t, err)
	want := []*findingv1alpha1.Record{findingRecord(outsideAt("R1")), findingRecord(outsideAt("R2")), writtenImport(2)}
	if len(c.Records) != len(want) || c.Kind != KindDetectorFindings {
		t.Fatalf("read back %d records of kind %q", len(c.Records), c.Kind)
	}
	for i := range want {
		if !proto.Equal(c.Records[i], want[i]) {
			t.Errorf("record %d = %v, want %v", i, c.Records[i], want[i])
		}
	}
	again := openDetectorLog(t, dir)
	last, ok := again.LastImport("acme-scan")
	if !ok || last.GetBatchSequence() != 1 || last.GetFindingsWritten() != 2 {
		t.Errorf("LastImport after a reopen = %v, %t", last, ok)
	}
	if _, ok := again.LastImport("other"); ok {
		t.Error("LastImport of a detector the log holds none of answered")
	}
}

// TestAnImportIsRefusedWholeAndWritesNothing: a finding the log holds under
// its id and verdict, with the same content or another, a batch sequence at
// or below the detector's last, a finding of another detector or descriptor
// than the report's, a finding of the built-in detector and a report the
// log does not write each refuse the import, leaving the live segment as it
// was; an import of a later batch is the control.
func TestAnImportIsRefusedWholeAndWritesNothing(t *testing.T) {
	dir := logDir(t)
	l := openDetectorLog(t, dir)
	if _, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, importReport(5)); err != nil {
		t.Fatal(err)
	}
	before := contents(t, livePath(dir))
	conflict := change04(outsideAt("R1"), func(f *findingv1alpha1.FindingRecord) {
		f.Finding.Severity = controlv1.FindingSeverity_FINDING_SEVERITY_LOW
	})
	otherDescriptor := change04(outsideAt("R3"), func(f *findingv1alpha1.FindingRecord) { f.Detector.DescriptorDigest = batchDigest })
	noSerial := importReport(6)
	noSerial.DescriptorSerial = 0
	for name, c := range map[string]struct {
		findings []*findingv1alpha1.FindingRecord
		report   *findingv1alpha1.ImportReport
		want     error
	}{
		"a duplicate":            {[]*findingv1alpha1.FindingRecord{outsideAt("R2"), outsideAt("R1")}, importReport(6), ErrHeld},
		"a conflict":             {[]*findingv1alpha1.FindingRecord{outsideAt("R2"), conflict}, importReport(6), ErrHeld},
		"twice in the batch":     {[]*findingv1alpha1.FindingRecord{outsideAt("R2"), outsideAt("R2")}, importReport(6), ErrHeld},
		"the last sequence":      {[]*findingv1alpha1.FindingRecord{outsideAt("R2")}, importReport(5), ErrRecord},
		"a lower sequence":       {[]*findingv1alpha1.FindingRecord{outsideAt("R2")}, importReport(4), ErrRecord},
		"another descriptor":     {[]*findingv1alpha1.FindingRecord{outsideAt("R2"), otherDescriptor}, importReport(6), ErrRecord},
		"the built-in detector":  {[]*findingv1alpha1.FindingRecord{builtin04()}, importReport(6), ErrRecord},
		"a report it won't take": {[]*findingv1alpha1.FindingRecord{outsideAt("R2")}, noSerial, ErrRecord},
		"no report":              {[]*findingv1alpha1.FindingRecord{outsideAt("R2")}, nil, ErrRecord},
	} {
		if _, err := l.Import(bg, c.findings, c.report); !errors.Is(err, c.want) {
			t.Errorf("%s: Import = %v, want %v", name, err, c.want)
		}
		if got := contents(t, livePath(dir)); !bytes.Equal(got, before) {
			t.Fatalf("%s: the refused import changed the live segment", name)
		}
	}
	got, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R2")}, importReport(6))
	if err != nil || got.Written != 1 {
		t.Errorf("the control: Import = %+v, %v", got, err)
	}
}

// TestAHeldFindingIsCountedInTheRefusal: the Result of a refused import
// counts the duplicate and names the conflict.
func TestAHeldFindingIsCountedInTheRefusal(t *testing.T) {
	l := openDetectorLog(t, logDir(t))
	if _, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1"), outsideAt("R2")}, importReport(1)); err != nil {
		t.Fatal(err)
	}
	conflict := change04(outsideAt("R2"), func(f *findingv1alpha1.FindingRecord) {
		f.Finding.Severity = controlv1.FindingSeverity_FINDING_SEVERITY_LOW
	})
	got, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1"), conflict, outsideAt("R3")}, importReport(2))
	if !errors.Is(err, ErrHeld) || got.Duplicates != 1 || len(got.Conflicts) != 1 || got.Conflicts[0] != conflict.GetFinding().GetFindingId() {
		t.Errorf("Import = %+v, %v; want one duplicate and the conflict named", got, err)
	}
}

// TestEachKindOfLogRefusesTheOthersWriterAndReader: supervision's writer
// and reader refuse a detector findings log and the import's writer and
// reader the log supervision writes, each naming the kinds; an import into
// supervision's log and a supervise write into a detector log are refused.
func TestEachKindOfLogRefusesTheOthersWriterAndReader(t *testing.T) {
	det, sup := logDir(t), logDir(t)
	dl := openDetectorLog(t, det)
	if _, err := dl.Write(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, report()); !errors.Is(err, ErrRecord) {
		t.Errorf("a supervise write into a detector log = %v, want ErrRecord", err)
	}
	if _, err := dl.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, importReport(1)); err != nil {
		t.Fatal(err)
	}
	mustDo(t, dl.Close())
	sl := openLog(t, sup)
	if _, err := sl.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, importReport(1)); !errors.Is(err, ErrRecord) {
		t.Errorf("an import into the log supervision writes = %v, want ErrRecord", err)
	}
	write(t, sl, builtin04())
	mustDo(t, sl.Close())
	eachReadsItsOwnKind(t, det, sup)
}

// eachReadsItsOwnKind fails unless the writers and readers of one kind
// refuse the detector log det or supervision's log sup of the other, naming
// both kinds.
func eachReadsItsOwnKind(t *testing.T, det, sup string) {
	t.Helper()
	namesKinds := func(err error) bool {
		return errors.Is(err, recordlog.ErrLogKind) && strings.Contains(err.Error(), `"findings"`) && strings.Contains(err.Error(), `"detector-findings"`)
	}
	if l, err := Open(cfg(det)); !namesKinds(err) || l != nil {
		t.Errorf("Open of a detector log = %v", err)
	}
	if l, err := OpenDetector(cfg(sup)); !namesKinds(err) || l != nil {
		t.Errorf("OpenDetector of supervision's log = %v", err)
	}
	if _, err := ReadDir(det); !namesKinds(err) {
		t.Errorf("ReadDir of a detector log = %v", err)
	}
	if _, err := ReadDetectorLog(sup); !namesKinds(err) {
		t.Errorf("ReadDetectorLog of supervision's log = %v", err)
	}
}

// TestEitherReaderReadsEachKind: ReadAnyDir reads a detector log and the
// log supervision writes, naming the kind of each.
func TestEitherReaderReadsEachKind(t *testing.T) {
	det, sup := logDir(t), logDir(t)
	dl := openDetectorLog(t, det)
	if _, err := dl.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, importReport(1)); err != nil {
		t.Fatal(err)
	}
	mustDo(t, dl.Close())
	sl := openLog(t, sup)
	write(t, sl, builtin04())
	mustDo(t, sl.Close())
	for dir, kind := range map[string]string{det: KindDetectorFindings, sup: KindFindings} {
		c, err := ReadAnyDir(dir)
		if err != nil || c.Kind != kind || len(c.Records) != 2 {
			t.Errorf("ReadAnyDir of a log of %s = %d records of %q, %v", kind, len(c.Records), c.Kind, err)
		}
	}
}

// TestALineOfTheOtherKindIsDamage: a supervise report, a built-in finding
// or a header in a detector log, and an import report or an outside
// finding in supervision's log, are refused by the writer's open; the
// same lines in a log of their own kind are the controls.
func TestALineOfTheOtherKindIsDamage(t *testing.T) {
	outsideWrite := rawLine(t, findingRecord(outsideAt("R1"))) + rawLine(t, writtenImport(1))
	for name, c := range map[string]struct {
		detector bool
		body     string
	}{
		"a supervise report in a detector log": {true, rawLine(t, findingRecord(outsideAt("R1"))) + line(t, writtenReport(1))},
		"a built-in finding in a detector log": {true, line(t, findingRecord(builtin04())) + rawLine(t, writtenImport(1))},
		"a header in a detector log":           {true, headerWith(t, headerA) + outsideWrite},
		"an import report in supervision's":    {false, line(t, findingRecord(builtin04())) + rawLine(t, writtenImport(1))},
	} {
		dir := logDir(t)
		openAs := Open
		if c.detector {
			openAs = OpenDetector
			l := openDetectorLog(t, dir)
			mustDo(t, l.Close())
		} else {
			mustDo(t, openLogAndClose(dir))
		}
		writeFile(t, livePath(dir), c.body)
		if l, err := openAs(cfg(dir)); !errors.Is(err, ErrDamaged) || l != nil {
			t.Errorf("%s: open = %v, want ErrDamaged", name, err)
		}
	}
	control := logDir(t)
	mustDo(t, openDetectorLog(t, control).Close())
	writeFile(t, livePath(control), outsideWrite)
	openDetectorLog(t, control)
}

// TestAnImportReportNotAboveItsDetectorsLastIsDamage: two import reports of
// one detector at one sequence are refused at the open; the same reports of
// two detectors are the control.
func TestAnImportReportNotAboveItsDetectorsLastIsDamage(t *testing.T) {
	other := change04(outsideAt("R1"), func(f *findingv1alpha1.FindingRecord) {
		f.Detector.DetectorId = "beta-scan"
		f.Finding.FindingId = detector.ID("beta-scan", "tenant-a", "project-a", runID, "R1", "1", f.Anchor)
	})
	otherReport := writtenImport(1)
	otherReport.GetImportReport().DetectorId = "beta-scan"
	first := detectorLine(t, findingRecord(outsideAt("R1"))) + detectorLine(t, writtenImport(1))
	dir := logDir(t)
	mustDo(t, openDetectorLog(t, dir).Close())
	writeFile(t, livePath(dir), first+detectorLine(t, findingRecord(outsideAt("R2")))+detectorLine(t, writtenImport(1)))
	if l, err := OpenDetector(cfg(dir)); !errors.Is(err, ErrDamaged) || l != nil {
		t.Errorf("a repeated sequence: OpenDetector = %v, want ErrDamaged", err)
	}
	control := logDir(t)
	mustDo(t, openDetectorLog(t, control).Close())
	writeFile(t, livePath(control), first+detectorLine(t, findingRecord(other))+detectorLine(t, otherReport))
	l := openDetectorLog(t, control)
	if last, ok := l.LastImport("beta-scan"); !ok || last.GetBatchSequence() != 1 {
		t.Errorf("the control: LastImport = %v, %t", last, ok)
	}
}

// TestAnImportACrashCutIsCutAndItsBatchNotTheLast: findings with no report
// after them, as a crash between the append's lines leaves them, are cut
// by the next open, which knows the batch before as the detector's last.
func TestAnImportACrashCutIsCutAndItsBatchNotTheLast(t *testing.T) {
	dir := logDir(t)
	l := openDetectorLog(t, dir)
	if _, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, importReport(1)); err != nil {
		t.Fatal(err)
	}
	mustDo(t, l.Close())
	committed := contents(t, livePath(dir))
	appendTo(t, livePath(dir), detectorLine(t, findingRecord(outsideAt("R2")))+`{"importReport":{"schemaVersion":"0.4"`)
	again := openDetectorLog(t, dir)
	if got := contents(t, livePath(dir)); !bytes.Equal(got, committed) {
		t.Errorf("the open left %d bytes, want the %d of the committed batch", len(got), len(committed))
	}
	if last, ok := again.LastImport("acme-scan"); !ok || last.GetBatchSequence() != 1 {
		t.Errorf("LastImport = %v, %t; want batch 1", last, ok)
	}
	if got, err := again.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R2")}, importReport(2)); err != nil || got.Written != 1 {
		t.Errorf("the batch imported again: %+v, %v", got, err)
	}
}

// TestATornTailOfTheOtherKindIsDamage: a live segment of a detector log
// ending in the start of a supervise report, and one of supervision's log
// ending in the start of an import report, are refused rather than cut;
// the start of a line of their own kind is the control.
func TestATornTailOfTheOtherKindIsDamage(t *testing.T) {
	for name, c := range map[string]struct {
		detector bool
		tail     string
		damaged  bool
	}{
		"a supervise report starting in a detector log": {true, `{"superviseReport":{"schemaVersion"`, true},
		"an import report starting in supervision's":    {false, `{"importReport":{"schemaVersion"`, true},
		"an import report starting in a detector log":   {true, `{"importReport":{"schemaVersion"`, false},
		"a supervise report starting in supervision's":  {false, `{"superviseReport":{"schemaVersion"`, false},
	} {
		dir := logDir(t)
		openAs := Open
		if c.detector {
			openAs = OpenDetector
		}
		l, err := openAs(cfg(dir))
		mustDo(t, err)
		mustDo(t, l.Close())
		writeFile(t, livePath(dir), c.tail)
		l, err = openAs(cfg(dir))
		if l != nil {
			_ = l.Close()
		}
		if errors.Is(err, ErrDamaged) != c.damaged {
			t.Errorf("%s: open = %v, want damaged %t", name, err, c.damaged)
		}
	}
}

// TestAnImportReportIsHeldToWhatAnImportWrites: each member out of form is
// refused naming it; the report as written is the control.
func TestAnImportReportIsHeldToWhatAnImportWrites(t *testing.T) {
	edit := func(f func(*findingv1alpha1.ImportReport)) *findingv1alpha1.Record {
		r := writtenImport(1)
		f(r.GetImportReport())
		return r
	}
	for want, r := range map[string]*findingv1alpha1.Record{
		"import_report: not a member of schema": edit(func(r *findingv1alpha1.ImportReport) { r.SchemaVersion = "0.3" }),
		"tenant_id":                             edit(func(r *findingv1alpha1.ImportReport) { r.TenantId = "" }),
		"project_id":                            edit(func(r *findingv1alpha1.ImportReport) { r.ProjectId = "" }),
		"import_report.detector_id":             edit(func(r *findingv1alpha1.ImportReport) { r.DetectorId = detector.Builtin }),
		"import_report.descriptor_digest":       edit(func(r *findingv1alpha1.ImportReport) { r.DescriptorDigest = "sha256:12" }),
		"import_report.descriptor_serial":       edit(func(r *findingv1alpha1.ImportReport) { r.DescriptorSerial = 0 }),
		"import_report.batch_sequence":          edit(func(r *findingv1alpha1.ImportReport) { r.BatchSequence = 0 }),
		"import_report.batch_digest":            edit(func(r *findingv1alpha1.ImportReport) { r.BatchDigest = "" }),
		"import_report.findings_written":        edit(func(r *findingv1alpha1.ImportReport) { r.FindingsWritten = detector.MaxBatchFindings + 1 }),
		"import_report.imported_at":             edit(func(r *findingv1alpha1.ImportReport) { r.ImportedAt = nil }),
	} {
		if _, err := marshalLineIn(kindDetector, r); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	none := edit(func(r *findingv1alpha1.ImportReport) { r.FindingsWritten = 0 })
	if _, err := marshalLineIn(kindDetector, none); err == nil {
		t.Error("a report of no findings was written")
	}
	most := edit(func(r *findingv1alpha1.ImportReport) { r.FindingsWritten = detector.MaxBatchFindings })
	for name, r := range map[string]*findingv1alpha1.Record{"as written": writtenImport(1), "at the bound": most} {
		if _, err := marshalLineIn(kindDetector, r); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestLineSpellsARecordOfEitherKindOfLog: the line of an outside finding
// and of an import report, which the line of supervision's log refuses,
// reads back as the record.
func TestLineSpellsARecordOfEitherKindOfLog(t *testing.T) {
	for name, r := range map[string]*findingv1alpha1.Record{
		"an outside finding": findingRecord(outsideAt("R1")), "an import report": writtenImport(1), "a built-in finding": findingRecord(builtin04()),
	} {
		b, err := Line(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		back, err := unmarshalLineIn(kindEither, b)
		if err != nil || !proto.Equal(back, r) {
			t.Errorf("%s: read back %v, %v", name, back, err)
		}
	}
	if _, err := marshalLine(writtenImport(1)); err == nil {
		t.Error("supervision's line took an import report")
	}
}

// TestADetectorLogIsExportedWithItsImportReports: the export of a detector
// log is of version 0.3 and types the report import_report.
func TestADetectorLogIsExportedWithItsImportReports(t *testing.T) {
	dir := logDir(t)
	l := openDetectorLog(t, dir)
	if _, err := l.Import(bg, []*findingv1alpha1.FindingRecord{outsideAt("R1")}, importReport(1)); err != nil {
		t.Fatal(err)
	}
	mustDo(t, l.Close())
	var out bytes.Buffer
	tr, err := ExportDir(dir, ExportQuery{Limit: 10}, &out)
	if err != nil || tr.Counts[typeImport] != 1 || tr.Counts[typeFinding] != 1 {
		t.Fatalf("ExportDir = %+v, %v", tr, err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var header, report map[string]any
	mustDo(t, json.Unmarshal([]byte(lines[0]), &header))
	mustDo(t, json.Unmarshal([]byte(lines[2]), &report))
	if header["version"] != "0.3" || report["type"] != typeImport {
		t.Errorf("header %v, report line %v", header, report)
	}
}
