package obsrecords_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/ingest/obsrecords"
	"github.com/guardana/control/internal/observe"
)

// keptLine is a span of the fixture descriptor's tenant, project and source
// whose id is RecordsID of its members, computed apart from this package.
const keptLine = `{"observation":{"schemaVersion":"0.5","observationId":"obs-33a225f5ee8a11a2007d79c2ca3ec863",` +
	`"tenantId":"tenant-a","projectId":"project-a","eventTime":"2026-12-08T09:59:30Z","stage":"STAGE_COMPLETED",` +
	`"subject":{"kind":"SUBJECT_KIND_TOOL","name":"read_file"},` +
	`"correlation":{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7"}}}`

var arrival = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func fixture(t *testing.T) (*observev1.SourceDescriptor, string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/sensor.descriptor.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := ingest.ReadDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d, observe.DescriptorSHA256(raw)
}

func importString(t *testing.T, in string) obsrecords.Batch {
	t.Helper()
	d, sha := fixture(t)
	b, err := obsrecords.Import(strings.NewReader(in), d, sha, arrival)
	if err != nil {
		t.Fatal(err)
	}
	var kept uint64
	for range b.Observations {
		kept++
	}
	if c := b.Report.GetCounts(); c.GetRead() != c.GetObserved()+c.GetRefused() || c.GetObserved() != kept {
		t.Fatalf("counts %v do not account for every line, or %d observations", c, len(b.Observations))
	}
	return b
}

// The line past MaxBatchLines is refused unjudged, the line at it judged.
func TestTheBatchBoundRefusesOnlyTheLinesPastIt(t *testing.T) {
	blank := strings.Repeat("\n", obsrecords.MaxBatchLines-1)
	at := importString(t, blank+keptLine+"\n")
	if c := at.Report.GetCounts(); c.GetObserved() != 1 || c.GetRefusedBy()["not_a_record"] != obsrecords.MaxBatchLines-1 || c.GetRefusedBy()["over_batch"] != 0 {
		t.Errorf("the line at the bound: %v, want it kept", c)
	}
	past := importString(t, blank+"\n"+keptLine+"\n")
	if c := past.Report.GetCounts(); c.GetObserved() != 0 || c.GetRefusedBy()["over_batch"] != 1 || c.GetRead() != obsrecords.MaxBatchLines+1 {
		t.Errorf("the line past the bound: %v, want it read and refused over_batch", c)
	}
}

// The report's earliest event time is the oldest kept event, against which
// its arrival time is the batch's lag; a span with no event time and a
// refused line move neither end.
func TestTheReportSpansTheKeptEventsAndTheirArrival(t *testing.T) {
	older := strings.Replace(keptLine, "09:59:30Z", "09:40:00.250Z", 1)
	older = strings.Replace(older, "00f067aa0ba902b7", "b7ad6b7169203331", 1)
	older = strings.Replace(older, "obs-33a225f5ee8a11a2007d79c2ca3ec863", "obs-b3d67a19d727fdfe4d2766d1f7e5c7a5", 1)
	timeless := strings.Replace(keptLine, `"eventTime":"2026-12-08T09:59:30Z",`, "", 1)
	refused := strings.Replace(strings.Replace(keptLine, "09:59:30Z", "08:00:00Z", 1), "tenant-a", "tenant-b", 1)
	b := importString(t, keptLine+"\n"+older+"\n"+timeless+"\n"+refused+"\n")
	r := b.Report
	if r.GetCounts().GetObserved() != 3 || r.GetCounts().GetRefusedBy()["tenant"] != 1 {
		t.Fatalf("counts %v, want three kept and one refused for its tenant", r.GetCounts())
	}
	if got := r.GetEarliestEventTime().AsTime(); !got.Equal(time.Date(2026, 12, 8, 9, 40, 0, 250e6, time.UTC)) {
		t.Errorf("earliest %v", got)
	}
	if got := r.GetLatestEventTime().AsTime(); !got.Equal(time.Date(2026, 12, 8, 9, 59, 30, 0, time.UTC)) {
		t.Errorf("latest %v", got)
	}
	if lag := r.GetReceivedTime().AsTime().Sub(r.GetEarliestEventTime().AsTime()); lag != 19*time.Minute+59*time.Second+750*time.Millisecond {
		t.Errorf("lag %v", lag)
	}
	for _, o := range b.Observations {
		if !o.GetReceivedTime().AsTime().Equal(arrival) || o.GetSource().GetKind() != observe.KindObservationRecords {
			t.Errorf("%s: received %v, source %v", o.GetObservationId(), o.GetReceivedTime().AsTime(), o.GetSource())
		}
	}
}

// What is not input is an error, never a count: no reader, a descriptor the
// importer does not serve, and an arrival time no record carries.
func TestImportRefusesWhatItCannotServe(t *testing.T) {
	d, sha := fixture(t)
	if _, err := obsrecords.Import(nil, d, sha, arrival); err == nil {
		t.Error("no reader was imported")
	}
	if _, err := obsrecords.Import(strings.NewReader(""), d, strings.ToUpper(sha), arrival); !errors.Is(err, obsrecords.ErrDescriptor) {
		t.Errorf("an upper-case digest: %v", err)
	}
	if _, err := obsrecords.Import(strings.NewReader(""), d, sha, time.Time{}); !errors.Is(err, obsrecords.ErrReceived) {
		t.Errorf("no arrival time: %v", err)
	}
	if _, err := obsrecords.Import(strings.NewReader(""), nil, sha, arrival); !errors.Is(err, obsrecords.ErrDescriptor) {
		t.Errorf("no descriptor: %v", err)
	}
	other, err := ingest.ReadDescriptor(mustRead(t, "../proclog/testdata/host.descriptor.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obsrecords.Import(strings.NewReader(""), other, sha, arrival); !errors.Is(err, obsrecords.ErrDescriptor) || !strings.Contains(err.Error(), "kind") {
		t.Errorf("a descriptor of another kind: %v", err)
	}
	if err := obsrecords.Check(other); !errors.Is(err, obsrecords.ErrDescriptor) {
		t.Errorf("Check of another kind: %v", err)
	}
	if b, err := obsrecords.Import(strings.NewReader(""), d, sha, arrival); err != nil || b.Report.GetCounts().GetRead() != 0 || b.Report.GetInputFirstLineSha256() != "" {
		t.Errorf("an empty input: %v, %v", b.Report, err)
	}
}

// A line the codec would refuse once completed is refused, so nothing the
// log could not read back is kept; the same line with a valid trace is kept.
func TestTheCompletedRecordIsJudgedByTheCodec(t *testing.T) {
	b := importString(t, strings.Replace(keptLine, `"stage":"STAGE_COMPLETED"`, `"stage":"STAGE_COMPLETED","subject":{}`, 1)+"\n")
	if b.Report.GetCounts().GetRefusedBy()["not_a_record"] != 1 {
		t.Errorf("a duplicate member: %v", b.Report.GetCounts())
	}
	connection := strings.Replace(keptLine, "SUBJECT_KIND_TOOL", "SUBJECT_KIND_CONNECTION", 1)
	if b := importString(t, connection+"\n"); b.Report.GetCounts().GetRefusedBy()["record"] != 1 {
		t.Errorf("a connection from an outside sensor: %v", b.Report.GetCounts())
	}
	for _, o := range importString(t, keptLine+"\n").Observations {
		line, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_Observation{Observation: o}})
		if err != nil || !bytes.Contains(line, []byte(`"kind":"observation-records"`)) {
			t.Errorf("the kept line: %s, %v", line, err)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A sensor that writes a record per stage of one span would give the span
// one id three times, and the log would count two as conflicts: only an
// ended span is kept, so one span is one record.
func TestOnlyAnEndedSpanIsKept(t *testing.T) {
	stage := func(s string) string {
		return strings.Replace(keptLine, `"stage":"STAGE_COMPLETED"`, `"stage":"`+s+`"`, 1)
	}
	b := importString(t, stage("STAGE_PROPOSED")+"\n"+stage("STAGE_STARTED")+"\n"+stage("STAGE_COMPLETED")+"\n")
	if c := b.Report.GetCounts(); c.GetObserved() != 1 || c.GetRefusedBy()["stage"] != 2 {
		t.Fatalf("counts %v, want the completed span kept and two stages refused", c)
	}
	if got := b.Observations[0].GetStage(); got != observev1.Stage_STAGE_COMPLETED {
		t.Errorf("kept stage %s", got)
	}
	for _, s := range []string{"STAGE_FAILED", "STAGE_COMPLETED"} {
		if c := importString(t, stage(s)+"\n").Report.GetCounts(); c.GetObserved() != 1 {
			t.Errorf("%s: %v, want it kept", s, c)
		}
	}
	for name, stageMember := range map[string]string{"indirect": `"stage":"STAGE_INDIRECT",`, "undeclared": `"stage":9,`, "absent": ""} {
		line := strings.Replace(keptLine, `"stage":"STAGE_COMPLETED",`, stageMember, 1)
		if c := importString(t, line+"\n").Report.GetCounts(); c.GetRefusedBy()["stage"] != 1 {
			t.Errorf("%s stage: %v, want it refused for its stage", name, c)
		}
	}
}

// A count of content the sensor says it dropped is a number the importer
// cannot check, so a line carrying one is refused and the report holds only
// the importer's own counts.
func TestASensorsContentCountIsRefused(t *testing.T) {
	line := strings.Replace(keptLine, `"stage"`, `"contentAttributesDropped":4294967295,"stage"`, 1)
	b := importString(t, line+"\n"+keptLine+"\n")
	c := b.Report.GetCounts()
	if c.GetRefusedBy()["content_dropped"] != 1 || c.GetObserved() != 1 || c.GetContentAttributesDropped() != 0 {
		t.Errorf("counts %v, want the line refused, the other kept and no content count", c)
	}
}
