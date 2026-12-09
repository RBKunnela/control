package observe_test

import (
	"errors"
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// recordsID is RecordsID of fixtureRecordsObservation, computed apart from
// this package: SHA-256 over "observation-id:records:1", tenant-a,
// project-a, outside-sensor and the fixture's trace and span ids, each
// preceded by its length as eight big-endian bytes.
const recordsID = "obs-33a225f5ee8a11a2007d79c2ca3ec863"

func recordsSource() *observev1.SourceRef {
	return &observev1.SourceRef{
		SourceId:         "outside-sensor",
		DescriptorSha256: fixtureDescriptorSHA256,
		Trust:            observev1.Trust_TRUST_PLATFORM,
		Kind:             observe.KindObservationRecords,
	}
}

// fixtureRecordsObservation is a span an outside sensor wrote, as its
// importer completes it.
func fixtureRecordsObservation() *observev1.Observation {
	return &observev1.Observation{
		SchemaVersion: "0.5",
		ObservationId: recordsID,
		TenantId:      "tenant-a",
		ProjectId:     "project-a",
		Source:        recordsSource(),
		EventTime:     ts("2026-10-04T10:00:00.250Z"),
		ReceivedTime:  ts("2026-10-04T10:05:00Z"),
		Stage:         observev1.Stage_STAGE_COMPLETED,
		Subject:       &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_TOOL, Name: "read_file"},
		Correlation:   &observev1.Correlation{TraceId: fixtureTraceID, SpanId: fixtureSpanID},
	}
}

func TestRecordsIDIsPinnedAndOfItsOwnDomain(t *testing.T) {
	o := fixtureRecordsObservation()
	if got := observe.RecordsID(o); got != recordsID {
		t.Fatalf("RecordsID = %s, want %s", got, recordsID)
	}
	span := observe.ObservationID("tenant-a", "project-a", "outside-sensor", fixtureTraceID, fixtureSpanID)
	if span == recordsID {
		t.Fatal("a span's id and an outside record's id share a domain")
	}
	for name, edit := range map[string]func(*observev1.Observation){
		"tenant":  func(o *observev1.Observation) { o.TenantId = "tenant-b" },
		"project": func(o *observev1.Observation) { o.ProjectId = "project-b" },
		"source":  func(o *observev1.Observation) { o.Source.SourceId = "outside-sensor-2" },
		"trace":   func(o *observev1.Observation) { o.Correlation.TraceId = strings.Repeat("a", 32) },
		"span":    func(o *observev1.Observation) { o.Correlation.SpanId = strings.Repeat("b", 16) },
	} {
		o := fixtureRecordsObservation()
		edit(o)
		if observe.RecordsID(o) == recordsID {
			t.Errorf("another %s keeps the id", name)
		}
	}
	o.Stage, o.EventTime, o.Subject.Name = observev1.Stage_STAGE_FAILED, ts("2026-10-04T11:00:00Z"), "write_file"
	if observe.RecordsID(o) != recordsID {
		t.Error("a member that does not identify the event moved the id")
	}
}

func TestARecordOfAnOutsideSensorIsHeldToItsKind(t *testing.T) {
	checkBothWays(t, "a span of an outside sensor", obsRecord(fixtureRecordsObservation()), "")
	for name, c := range map[string]struct {
		edit func(*observev1.Observation)
		want string
	}{
		"at 0.4":               {func(o *observev1.Observation) { o.SchemaVersion = "0.4" }, `source.kind: not a member of schema "0.4"`},
		"the span domain's id": {func(o *observev1.Observation) { o.ObservationId = span(o) }, "observation_id"},
		"independent":          {func(o *observev1.Observation) { o.Source.Trust = observev1.Trust_TRUST_INDEPENDENT }, "source.trust: TRUST_INDEPENDENT"},
		"a claimed run": {func(o *observev1.Observation) {
			o.Correlation.Basis, o.Correlation.RunId = observev1.Basis_BASIS_CLAIMED, fixtureRunID
		}, "correlation.run_id"},
		"a bound basis, no run": {func(o *observev1.Observation) { o.Correlation.Basis = observev1.Basis_BASIS_BOUND }, "correlation.basis"},
		"a connection subject":  {func(o *observev1.Observation) { o.Subject.Kind = observev1.SubjectKind_SUBJECT_KIND_CONNECTION }, "source.kind"},
		"a basis of none":       {func(o *observev1.Observation) { o.Correlation.Basis = observev1.Basis_BASIS_NONE }, ""},
	} {
		o := fixtureRecordsObservation()
		c.edit(o)
		checkBothWays(t, name, obsRecord(o), c.want)
	}
	other := fixtureObservation()
	other.ObservationId = observe.RecordsID(other)
	checkBothWays(t, "a span's record under the outside domain's id", obsRecord(other), "observation_id")
	at05 := fixtureObservation()
	at05.SchemaVersion = "0.5"
	checkBothWays(t, "a span at 0.5", obsRecord(at05), `schema_version: "0.5" on a record with no member of "0.5"`)
}

func span(o *observev1.Observation) string {
	return observe.ObservationID(o.GetTenantId(), o.GetProjectId(), o.GetSource().GetSourceId(),
		o.GetCorrelation().GetTraceId(), o.GetCorrelation().GetSpanId())
}

func TestAnOutsideSensorsReportIsRunless(t *testing.T) {
	report := func(edit func(*observev1.ImportReport)) *observev1.Record {
		r := fixtureRefusals()
		r.SchemaVersion, r.Source, r.EveryRunDoubted = "0.5", recordsSource(), false
		edit(r)
		return reportRecord(r)
	}
	checkBothWays(t, "a report", report(func(*observev1.ImportReport) {}), "")
	checkBothWays(t, "a report at 0.4", report(func(r *observev1.ImportReport) { r.SchemaVersion = "0.4" }), `source.kind: not a member of schema "0.4"`)
	checkBothWays(t, "a report doubting a run", report(func(r *observev1.ImportReport) { r.DoubtedRunIds = []string{fixtureRunID} }),
		`doubted_run_ids: set by a source of kind "observation-records"`)
}

// DecodeRecord is the codec's strict reading alone: what the decoder
// refuses it refuses, and a record that no rule of the record would take is
// still returned for its caller to complete.
func TestDecodeRecordReadsStrictlyAndJudgesNoRecord(t *testing.T) {
	r, err := observe.DecodeRecord([]byte(`{"observation":{"schemaVersion":"0.5","tenantId":"tenant-a"}}`))
	if err != nil || r.GetObservation().GetTenantId() != "tenant-a" {
		t.Fatalf("DecodeRecord = %v, %v; want the incomplete record", r, err)
	}
	for name, line := range map[string]string{
		"an unknown member":       `{"observation":{"schemaVersion":"0.5","content":"the prompt"}}`,
		"a member at its default": `{"observation":{"schemaVersion":"0.5","contentAttributesDropped":0}}`,
		"a duplicate member":      `{"observation":{"tenantId":"a","tenant_id":"b"}}`,
		"a null":                  `{"observation":null}`,
		"not JSON":                `observation`,
		"blank":                   ` `,
		"over the bound":          `{"observation":{"tenantId":"` + strings.Repeat("a", observe.MaxLineBytes) + `"}}`,
	} {
		if _, err := observe.DecodeRecord([]byte(line)); !errors.Is(err, observe.ErrLine) && !errors.Is(err, observe.ErrLineTooLong) {
			t.Errorf("%s: DecodeRecord = %v, want a refusal", name, err)
		}
	}
}

// An outside sensor's span is one record: it ended, and it carries no count
// of content only its sensor could have made.
func TestAnOutsideSensorsSpanEndedAndCountsNoContent(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*observev1.Observation)
		want string
	}{
		"proposed":           {func(o *observev1.Observation) { o.Stage = observev1.Stage_STAGE_PROPOSED }, "stage: STAGE_PROPOSED"},
		"started":            {func(o *observev1.Observation) { o.Stage = observev1.Stage_STAGE_STARTED }, "stage: STAGE_STARTED"},
		"unspecified":        {func(o *observev1.Observation) { o.Stage = observev1.Stage_STAGE_UNSPECIFIED }, "stage"},
		"undeclared":         {func(o *observev1.Observation) { o.Stage = 9 }, "stage"},
		"content dropped":    {func(o *observev1.Observation) { o.ContentAttributesDropped = 1 }, "content_attributes_dropped"},
		"failed":             {func(o *observev1.Observation) { o.Stage = observev1.Stage_STAGE_FAILED }, ""},
		"completed, nothing": {func(*observev1.Observation) {}, ""},
	} {
		o := fixtureRecordsObservation()
		c.edit(o)
		checkBothWays(t, name, obsRecord(o), c.want)
	}
	span := fixtureObservation()
	span.Stage = observev1.Stage_STAGE_STARTED
	checkBothWays(t, "a started span of a trace source", obsRecord(span), "")
}
