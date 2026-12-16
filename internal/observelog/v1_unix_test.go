//go:build unix

package observelog

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/segmentlog"
	"google.golang.org/protobuf/proto"
)

// The write of an outside sensor's span as the previous release's importer
// logged it, copied from the sensor suite's want.records of that release.
const (
	sensorObservation05 = `{"observation":{"schemaVersion":"0.5","observationId":"obs-33a225f5ee8a11a2007d79c2ca3ec863","tenantId":"tenant-a","projectId":"project-a","source":{"sourceId":"outside-sensor","descriptorSha256":"085aa9058fee829d8a016aef53ab3be0b85092eaa88319cbea238e6905af4147","trust":"TRUST_PLATFORM","kind":"observation-records"},"eventTime":"2026-12-08T09:59:30Z","receivedTime":"2026-12-08T10:00:00Z","stage":"STAGE_COMPLETED","subject":{"kind":"SUBJECT_KIND_TOOL","name":"read_file","operation":"execute_tool"},"outcome":{"status":"STATUS_OK"},"correlation":{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7"}}}` + "\n"
	sensorReport05      = `{"importReport":{"schemaVersion":"0.5","tenantId":"tenant-a","projectId":"project-a","source":{"sourceId":"outside-sensor","descriptorSha256":"085aa9058fee829d8a016aef53ab3be0b85092eaa88319cbea238e6905af4147","trust":"TRUST_PLATFORM","kind":"observation-records"},"receivedTime":"2026-12-08T10:00:00Z","inputFirstLineSha256":"616d6691c1f11a26bc345b3be7aeb8b496fa0b00e74e55b2868d98c0d8cfffb2","inputBytes":"409","counts":{"read":"1","observed":"1"},"earliestEventTime":"2026-12-08T09:59:30Z","latestEventTime":"2026-12-08T09:59:30Z"}}` + "\n"
)

// olderReport is the report of the fixture's first write at "0.1", as the
// previous release wrote a report naming no member of a later minor.
func olderReport() *observev1.ImportReport {
	r := report("2026-10-04T10:05:00Z")
	r.SchemaVersion = observe.SchemaVersion
	return r
}

// olderLog is a log of the previous release's lines: a 0.1 write of spanA
// and the sensor's 0.5 write.
func olderLog(t *testing.T) string {
	t.Helper()
	return string(observationLine(t, observation(spanA, "read_file", "2026-10-04T10:05:00Z"))) +
		string(importReportLine(t, olderReport())) +
		sensorObservation05 + sensorReport05
}

func decodedLine(t *testing.T, line string) *observev1.Record {
	t.Helper()
	r, err := observe.UnmarshalLine([]byte(line))
	mustDo(t, err)
	return r
}

// at10 is a copy of o at 1.0.
func at10(o *observev1.Observation) *observev1.Observation {
	c := proto.CloneOf(o)
	c.SchemaVersion = observe.SchemaVersion10
	return c
}

// TestALogOfThePreviousReleaseIsReadAndItsRecordsAt10AreDuplicates: the
// writer opens a log of 0.1 and 0.5 lines, the same observations at 1.0 are
// duplicates, and one of them with another subject is a conflict.
func TestALogOfThePreviousReleaseIsReadAndItsRecordsAt10AreDuplicates(t *testing.T) {
	dir := logDir(t)
	rawLive(t, dir, olderLog(t))
	c, err := ReadLog(dir)
	if err != nil || len(c.Records) != 4 || c.Newer != 0 {
		t.Fatalf("ReadLog = %d records, newer %d, %v; want the 4 lines", len(c.Records), c.Newer, err)
	}
	l := openLog(t, dir)
	if got := write(t, l, report("2026-12-14T10:00:00Z"), at10(observation(spanA, "read_file", "2026-12-14T10:00:00Z"))); got.Duplicates != 1 || got.Observations != 0 || got.Conflicts != 0 {
		t.Errorf("the 0.1 observation again at 1.0 = %+v, want one duplicate", got)
	}
	sensor := decodedLine(t, sensorObservation05).GetObservation()
	sensorReport := decodedLine(t, sensorReport05).GetImportReport()
	sensorReport.SchemaVersion = observe.SchemaVersion10
	if got := write(t, l, sensorReport, at10(sensor)); got.Duplicates != 1 || got.Observations != 0 || got.Conflicts != 0 {
		t.Errorf("the 0.5 observation again at 1.0 = %+v, want one duplicate", got)
	}
	changed := at10(sensor)
	changed.Subject.Name = "write_file"
	if got := write(t, l, sensorReport, changed); got.Conflicts != 1 || got.Duplicates != 0 {
		t.Errorf("a 1.0 copy with another subject = %+v, want one conflict", got)
	}
}

// laterLine is spanB's observation with its version set to v and a member
// this build cannot name, as a later release may write it.
func laterLine(t *testing.T, v string) string {
	t.Helper()
	b := observationLine(t, observation(spanB, "write_file", "2026-10-04T11:00:00Z"))
	return strings.Replace(string(b), `"schemaVersion":"0.1"`, `"schemaVersion":"`+v+`","laterMember":1`, 1)
}

// logWithLater is a log of a 0.1 write, then a write of one line at version
// v closed by a 1.0 report.
func logWithLater(t *testing.T, v string) string {
	t.Helper()
	dir := logDir(t)
	rawLive(t, dir, string(observationLine(t, observation(spanA, "read_file", "2026-10-04T10:05:00Z")))+
		string(importReportLine(t, olderReport()))+
		laterLine(t, v)+string(importReportLine(t, report("2026-10-04T11:00:00Z"))))
	return dir
}

func refusedAsVersion(t *testing.T, what string, err error, version string) {
	t.Helper()
	if !errors.Is(err, ErrVersion) || errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), "record version "+version+" is ") {
		t.Errorf("%s = %v; want ErrVersion naming %s, not ErrDamaged", what, err, version)
	}
}

// exportGaps exports the log in dir and returns its gaps' reasons and how
// many records it holds besides them.
func exportGaps(t *testing.T, dir string) ([]string, int) {
	t.Helper()
	x, err := exportOf(t, dir, Query{Limit: 100})
	mustDo(t, err)
	var gaps []string
	for _, r := range x.records {
		if r["type"] == "gap" {
			gaps = append(gaps, r["reason"].(string))
		}
	}
	return gaps, len(x.records) - len(gaps)
}

// TestALineOfALaterMinorIsCountedAndNeverDamage: a reader skips a 1.1 line,
// counts it as Newer and keeps the report that closes its write; the export
// makes it an unsupported_version gap; the writer refuses the log as of a
// version it does not read, never as damaged.
func TestALineOfALaterMinorIsCountedAndNeverDamage(t *testing.T) {
	dir := logWithLater(t, "1.1")
	for name, read := range map[string]func() (Committed, error){
		"ReadLog":       func() (Committed, error) { return ReadLog(dir) },
		"ReadDir":       func() (Committed, error) { return ReadDir(dir) },
		"ReadCommitted": func() (Committed, error) { return ReadCommitted(livePath(dir)) },
	} {
		c, err := read()
		if err != nil || c.Newer != 1 || len(c.Records) != 3 || c.Unclosed {
			t.Errorf("%s = %d records, newer %d, unclosed %t, %v; want 3 records and one newer line", name, len(c.Records), c.Newer, c.Unclosed, err)
			continue
		}
		if c.Records[2].GetImportReport() == nil {
			t.Errorf("%s: the later write's report is not kept: %v", name, c.Records[2])
		}
	}
	refusedAsVersion(t, "Open", openLogAndClose(dir), "1.1")
	gaps, kept := exportGaps(t, dir)
	if !reflect.DeepEqual(gaps, []string{gapVersion}) || kept != 3 {
		t.Errorf("the export: gaps %v and %d records; want one %s gap and 3 records", gaps, kept, gapVersion)
	}
}

// TestAReportOfALaterMinorClosesItsWrite: a 1.1 import report a counting
// reader skips still closes the write before it, so that write's records
// are read and only what follows the report is unclosed.
func TestAReportOfALaterMinorClosesItsWrite(t *testing.T) {
	report11 := strings.Replace(string(importReportLine(t, report("2026-10-04T11:00:00Z"))), `"schemaVersion":"1.0"`, `"schemaVersion":"1.1"`, 1)
	cut := string(observationLine(t, at10(observation(spanC, "read_file", "2026-10-04T12:00:00Z"))))
	for name, c := range map[string]struct {
		after    string
		unclosed bool
	}{
		"the last write":       {"", false},
		"a write cut after it": {cut, true},
	} {
		dir := logDir(t)
		rawLive(t, dir, string(observationLine(t, observation(spanA, "read_file", "2026-10-04T10:05:00Z")))+
			string(importReportLine(t, olderReport()))+
			string(observationLine(t, at10(observation(spanB, "write_file", "2026-10-04T11:00:00Z"))))+
			report11+c.after)
		for what, read := range map[string]func() (Committed, error){
			"ReadLog":       func() (Committed, error) { return ReadLog(dir) },
			"ReadCommitted": func() (Committed, error) { return ReadCommitted(livePath(dir)) },
		} {
			got, err := read()
			if err != nil || got.Newer != 1 || len(got.Records) != 3 || got.Unclosed != c.unclosed {
				t.Errorf("%s: %s = %d records, newer %d, unclosed %t, %v; want 3 records, one newer line, unclosed %t",
					name, what, len(got.Records), got.Newer, got.Unclosed, err, c.unclosed)
				continue
			}
			if id := got.Records[2].GetObservation().GetObservationId(); id != observe.ObservationID("tenant-a", "project-a", "agent-runtime", traceID, spanB) {
				t.Errorf("%s: %s's third record is %v, want spanB's observation", name, what, got.Records[2])
			}
		}
	}
}

// TestALineOfAnotherMajorIsRefusedNamingIt: a 2.0 line is refused by every
// reader and the writer as of a version this build does not read, naming
// it; the export makes it the gap it makes of any version it does not read.
// A 0.6 line is still damage.
func TestALineOfAnotherMajorIsRefusedNamingIt(t *testing.T) {
	dir := logWithLater(t, "2.0")
	_, err := ReadLog(dir)
	refusedAsVersion(t, "ReadLog", err, "2.0")
	_, err = ReadCommitted(livePath(dir))
	refusedAsVersion(t, "ReadCommitted", err, "2.0")
	refusedAsVersion(t, "Open", openLogAndClose(dir), "2.0")
	if gaps, kept := exportGaps(t, dir); !reflect.DeepEqual(gaps, []string{gapVersion}) || kept != 3 {
		t.Errorf("the export: gaps %v and %d records; want one %s gap and 3 records", gaps, kept, gapVersion)
	}
	old := logWithLater(t, "0.6")
	if _, err := ReadLog(old); !errors.Is(err, ErrDamaged) || errors.Is(err, ErrVersion) {
		t.Errorf("a 0.6 line: ReadLog = %v, want ErrDamaged", err)
	}
	if err := openLogAndClose(old); !errors.Is(err, ErrDamaged) {
		t.Errorf("a 0.6 line: Open = %v, want ErrDamaged", err)
	}
}

// TestACursorOfThePreviousReleaseResumesAfterA10Write: the golden's resumed
// cursor, which an export of the previous release gave, places the same
// records on the same bytes with a 1.0 write appended, and the export goes
// on to that write.
func TestACursorOfThePreviousReleaseResumesAfterA10Write(t *testing.T) {
	golden := readGolden(t, "log.jsonl")
	body := golden[:bytes.LastIndexByte(golden, '\n')+1]
	extended := append(bytes.Clone(body), observationLine(t, at10(observation(spanC, "read_file", "2026-12-14T10:00:00Z")))...)
	extended = append(extended, importReportLine(t, report("2026-12-14T10:00:00Z"))...)
	want := readGolden(t, "log.resumed.jsonl")
	wantLines := strings.Split(strings.TrimSuffix(string(want), "\n"), "\n")
	var out bytes.Buffer
	if _, err := Export(source(t, "log.jsonl", extended), Query{After: goldenCases["log.resumed.jsonl"].After, Limit: 100}, &out); err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	resumed := wantLines[1 : len(wantLines)-1]
	if len(got) < len(resumed)+4 || !reflect.DeepEqual(got[1:1+len(resumed)], resumed) {
		t.Fatalf("after the cursor:\n%s\nwant first\n%s", strings.Join(got, "\n"), strings.Join(resumed, "\n"))
	}
	var tail []string
	for _, l := range got[len(got)-3 : len(got)-1] {
		var rec struct {
			Type   string
			Offset int
		}
		mustDo(t, json.Unmarshal([]byte(l), &rec))
		tail = append(tail, rec.Type)
		if rec.Offset < len(body) {
			t.Errorf("a record at %d, before the 1.0 write at %d", rec.Offset, len(body))
		}
	}
	if !reflect.DeepEqual(tail, []string{typeObservation, typeImportReport}) {
		t.Errorf("the export ends with %v, want the 1.0 write", tail)
	}
}

// TestASealedSegmentStaysAsSealedAfterA10Write: segments sealed over 0.1
// writes keep their bytes and their manifest entries when a 1.0 write seals
// the next.
func TestASealedSegmentStaysAsSealedAfterA10Write(t *testing.T) {
	dir := logDir(t)
	c := cfg(dir)
	c.SegmentBytes = writeSize(t)
	c.MaxBytes = 5 * c.SegmentBytes
	l, err := Open(c)
	mustDo(t, err)
	for _, span := range []string{spanA, spanB} {
		write(t, l, olderReport(), observation(span, "read_file", "2026-10-04T10:05:00Z"))
	}
	write(t, l, report("2026-12-14T10:00:00Z"), at10(observation(spanC, "read_file", "2026-12-14T10:00:00Z")))
	before := l.Manifest().Segments
	files := otherFiles(t, dir)
	if sealed, _ := l.Manifest().Counts(); sealed != 2 {
		t.Fatalf("%d segments sealed, want 2", sealed)
	}
	write(t, l, report("2026-12-14T10:01:00Z"), at10(observation("d7ad6b7169203331", "read_file", "2026-12-14T10:01:00Z")))
	after := l.Manifest().Segments
	mustDo(t, l.Close())
	if len(after) != len(before)+1 || !reflect.DeepEqual(after[:len(before)], before) {
		t.Errorf("the sealed segments were\n%+v\nand are\n%+v", before, after)
	}
	again := otherFiles(t, dir)
	for name, b := range files {
		if !bytes.Equal(again[name], b) {
			t.Errorf("sealed segment %s changed", name)
		}
	}
}

// otherFiles holds each file of the log in dir but its live segment, its
// manifest and its lock, by name.
func otherFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	mustDo(t, err)
	out := map[string][]byte{}
	for _, e := range entries {
		switch e.Name() {
		case segmentlog.LiveName, segmentlog.ManifestName, segmentlog.LockName:
			continue
		}
		out[e.Name()] = contents(t, filepath.Join(dir, e.Name()))
	}
	if len(out) == 0 {
		t.Fatal("no sealed segment")
	}
	return out
}
