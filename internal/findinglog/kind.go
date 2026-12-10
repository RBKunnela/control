package findinglog

import (
	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/recordlog"
)

// The kinds of findings log a manifest names. A log supervision writes holds
// the built-in detector's findings, each write closed by a supervise report;
// a detector findings log holds the findings of detectors outside the
// product, each write the batch of one import closed by its import report.
// Neither kind's writer or reader opens the other's log.
const (
	KindFindings         = "findings"
	KindDetectorFindings = "detector-findings"
)

// logKind is the kind of log a line is judged for. kindEither is no log's:
// it takes any record a log of either kind holds, for a line asked of
// outside any log.
type logKind uint8

const (
	kindFindings logKind = iota
	kindDetector
	kindEither
)

// manifestName is the kind as a manifest names it.
func (k logKind) manifestName() string {
	if k == kindDetector {
		return KindDetectorFindings
	}
	return KindFindings
}

// kindOfManifest is the kind a manifest's log kind names, and false for one
// that names no findings log.
func kindOfManifest(name string) (logKind, bool) {
	switch name {
	case KindFindings:
		return kindFindings, true
	case KindDetectorFindings:
		return kindDetector, true
	}
	return 0, false
}

// recordConfigOf is the record log of kind k in dir as a reader opens it.
func recordConfigOf(k logKind, dir string) recordlog.Config {
	c := recordConfig(dir)
	c.LogKind = k.manifestName()
	return c
}

// admits holds a record to the kind of log it is a line of: the built-in
// detector's findings, supervise reports and a single-file log's header in
// a log supervision writes, and any other detector's findings and import
// reports in a detector findings log.
func (k logKind) admits(r *findingv1alpha1.Record) error {
	switch {
	case k == kindEither:
		return nil
	case r.GetImportReport() != nil && k == kindFindings:
		return fieldError("import_report: not a record of the log supervision writes")
	case r.GetSuperviseReport() != nil && k == kindDetector:
		return fieldError("supervise_report: not a record of a detector findings log")
	case r.GetLogHeader() != nil && k == kindDetector:
		return fieldError("log_header: not a record of a detector findings log")
	}
	if f := r.GetFindingRecord(); f != nil {
		return k.admitsFinding(f)
	}
	return nil
}

// admitsFinding holds a finding to the kind of log by its detector.
func (k logKind) admitsFinding(f *findingv1alpha1.FindingRecord) error {
	id := f.GetDetector().GetDetectorId()
	builtin := id == "" || id == detector.Builtin
	switch {
	case k == kindFindings && !builtin:
		return fieldError("detector.detector_id: not the built-in detector, whose findings alone this log holds")
	case k == kindDetector && builtin:
		return fieldError("detector.detector_id: the built-in detector, whose findings a detector findings log never holds")
	}
	return nil
}

// opens reports whether a line of the record member field may begin a line
// of a log of kind k; first says it is the first line of a single-file log.
func (k logKind) opens(field string, first bool) bool {
	switch field {
	case "finding_record":
		return true
	case "supervise_report":
		return k != kindDetector
	case "import_report":
		return k != kindFindings
	case "log_header":
		return first && k != kindDetector
	}
	return false
}

// closes reports whether r closes a write: a report of either kind.
func closes(r *findingv1alpha1.Record) bool {
	return r.GetSuperviseReport() != nil || r.GetImportReport() != nil
}

// written is how many findings the report r says its write appended, and
// false for a record that is no report.
func written(r *findingv1alpha1.Record) (uint64, bool) {
	switch {
	case r.GetSuperviseReport() != nil:
		return r.GetSuperviseReport().GetFindingsWritten(), true
	case r.GetImportReport() != nil:
		return r.GetImportReport().GetFindingsWritten(), true
	}
	return 0, false
}

// checkImportReport holds an import report to what an import writes: of
// "0.4", a tenant and a project, a detector outside the product, its
// descriptor's digest and serial, the batch's sequence and digest, from 1
// to detector.MaxBatchFindings findings written and the time of the import.
func checkImportReport(r *findingv1alpha1.ImportReport) error {
	if err := checkOrigin(r.GetSchemaVersion(), added{SchemaVersion04, "import_report"}, r.GetTenantId(), r.GetProjectId()); err != nil {
		return err
	}
	switch {
	case !detector.OutsideID(r.GetDetectorId()):
		return fieldError("import_report.detector_id: not a detector outside the product")
	case !canon.ValidDigest(r.GetDescriptorDigest()):
		return fieldError(`import_report.descriptor_digest: not "sha256:" and 64 lowercase hex digits`)
	case r.GetDescriptorSerial() < 1:
		return fieldError("import_report.descriptor_serial: not a serial")
	case r.GetBatchSequence() < 1:
		return fieldError("import_report.batch_sequence: not a sequence")
	case !canon.ValidDigest(r.GetBatchDigest()):
		return fieldError(`import_report.batch_digest: not "sha256:" and 64 lowercase hex digits`)
	case r.GetFindingsWritten() < 1 || r.GetFindingsWritten() > detector.MaxBatchFindings:
		return fieldError("import_report.findings_written: not from 1 to the findings of one batch")
	case !r.GetImportedAt().IsValid():
		return fieldError("import_report.imported_at: required")
	}
	return nil
}
