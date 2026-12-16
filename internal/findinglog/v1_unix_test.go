//go:build unix

package findinglog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	"github.com/guardana/control/internal/segmentlog"
	"google.golang.org/protobuf/proto"
)

// at is a copy of f under version v.
func at(f *findingv1.FindingRecord, v string) *findingv1.FindingRecord {
	c := proto.CloneOf(f)
	c.SchemaVersion = v
	return c
}

// reportAt is a copy of r under version v.
func reportAt(r *findingv1.SuperviseReport, v string) *findingv1.SuperviseReport {
	c := proto.CloneOf(r)
	c.SchemaVersion = v
	return c
}

// TestAnOlderFindingAndIts10CopyAreOneContent: the content digest leaves the
// version out and nothing else, and it is the SHA-256 of the record's wire
// encoding with no version.
func TestAnOlderFindingAndIts10CopyAreOneContent(t *testing.T) {
	older := builtin04()
	same, err := digest(at(older, SchemaVersion10))
	mustDo(t, err)
	got, err := digest(older)
	mustDo(t, err)
	if got != same {
		t.Fatalf("a 0.4 record and its 1.0 copy: digests %s and %s", got, same)
	}
	bare := at(older, "")
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(bare)
	mustDo(t, err)
	sum := sha256.Sum256(raw)
	if want := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("digest %s, want the wire encoding's %s", got, want)
	}
	other := at(older, SchemaVersion10)
	other.Finding.Severity = 1
	if d, err := digest(other); err != nil || d == got {
		t.Errorf("a 1.0 copy of another severity: digest %s, %v; want another than %s", d, err, got)
	}
}

// olderWrites are the lines of a log the previous release wrote: a 0.9
// writer's 0.1 write, then a write each of 0.2 and 0.4 findings and a report
// of 0.3, and the findings they hold.
func olderWrites(t *testing.T) (string, []*findingv1.FindingRecord) {
	t.Helper()
	f01, err := unmarshalLine([]byte(finding01))
	mustDo(t, err)
	f02 := finding02Record()
	f02.Finding.FindingId = idB
	f04 := builtin04()
	body := finding01 + report01 +
		line(t, findingRecord(f02)) + line(t, writtenReport(1)) +
		line(t, findingRecord(f04)) + line(t, writtenReport(1)) +
		line(t, reportRecord(egress03Record()))
	return body, []*findingv1.FindingRecord{f01.GetFindingRecord(), f02, f04}
}

// TestALogOfThePreviousReleaseReadsAndItsFindingsAt10AreDuplicates: the
// writer opens a log of 0.1 to 0.4 lines, and the same findings at 1.0 are
// duplicates; one of them with another severity is a conflict.
func TestALogOfThePreviousReleaseReadsAndItsFindingsAt10AreDuplicates(t *testing.T) {
	dir := logDir(t)
	body, older := olderWrites(t)
	rawLive(t, dir, body)
	l := openLog(t, dir)
	again := make([]*findingv1.FindingRecord, len(older))
	for i, f := range older {
		if f.GetSchemaVersion() == SchemaVersion10 {
			t.Fatalf("finding %d is already 1.0", i)
		}
		again[i] = at(f, SchemaVersion10)
	}
	got, err := l.Write(bg, again, reportAt(report(), SchemaVersion10))
	if err != nil || got.Written != 0 || got.Duplicates != len(older) || len(got.Conflicts) != 0 {
		t.Fatalf("the findings again at 1.0 = %+v, %v; want %d duplicates", got, err, len(older))
	}
	changed := at(older[2], SchemaVersion10)
	changed.Finding.Severity = 1
	got, err = l.Write(bg, []*findingv1.FindingRecord{changed}, reportAt(report(), SchemaVersion10))
	if err != nil || got.Written != 0 || len(got.Conflicts) != 1 {
		t.Fatalf("a 1.0 copy of another severity = %+v, %v; want one conflict", got, err)
	}
}

// TestA10RecordTakesTheMembersOfEveryOlderMinor: a 1.0 finding with the
// members of 0.2 and 0.4 and a 1.0 report with those of 0.2 and 0.3 are
// written and read, and so is a 1.0 record with none.
func TestA10RecordTakesTheMembersOfEveryOlderMinor(t *testing.T) {
	f := at(builtin04(), SchemaVersion10)
	f.Refs[0].GetEvent().RunId = runID
	f.RefsLeftOut = 1
	r := reportAt(egress03Record(), SchemaVersion10)
	tree := report02Record()
	r.Children, r.RunTree = tree.Children, tree.RunTree
	for name, rec := range map[string]*findingv1.Record{
		"a finding of every member": findingRecord(f),
		"a report of every member":  reportRecord(r),
		"a finding of none":         findingRecord(at(finding(idA, confirmed, "repeated_denial"), SchemaVersion10)),
		"a report of none":          reportRecord(reportAt(report(), SchemaVersion10)),
	} {
		b, err := marshalLine(rec)
		if err != nil {
			t.Errorf("%s: the writer: %v", name, err)
			continue
		}
		if got, err := unmarshalLine(b); err != nil || !proto.Equal(got, rec) {
			t.Errorf("%s: the reader: %v, %v", name, got, err)
		}
	}
}

// TestAnOlderMinorKeepsItsMemberGate: the shapes 1.0 takes stay refused
// under an older minor that does not hold them.
func TestAnOlderMinorKeepsItsMemberGate(t *testing.T) {
	for name, c := range map[string]struct {
		r     *findingv1.Record
		field string
	}{
		"a 0.4 finding of no 0.4 member": {findingRecord(at(finding(idA, confirmed, "repeated_denial"), SchemaVersion04)), "schema_version"},
		"a 0.1 finding with a detector":  {findingRecord(at(builtin04(), SchemaVersion01)), "detector"},
		"a 0.2 report with egress":       {reportRecord(reportAt(egress03Record(), SchemaVersion02)), "egress"},
	} {
		if _, err := marshalLine(c.r); err == nil || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the writer: %v; want a refusal naming %s", name, err, c.field)
		}
		if _, err := unmarshalLine(forge(t, c.r)); err == nil || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the reader: %v; want a refusal naming %s", name, err, c.field)
		}
	}
}

// laterWrite is a write of idB whose finding line is of version v and
// carries a member this build cannot name, closed by a 1.0 report counting
// it.
func laterWrite(t *testing.T, v string) string {
	t.Helper()
	b := string(forge(t, findingRecord(at(finding(idB, suspected, "outside"), v))))
	later := strings.Replace(b, `"schemaVersion":"`+v+`"`, `"schemaVersion":"`+v+`","laterMember":1`, 1)
	if later == b {
		t.Fatalf("no schemaVersion member in %s", b)
	}
	return later + "\n" +
		line(t, reportRecord(reportAt(writtenReport(1).GetSuperviseReport(), SchemaVersion10)))
}

// TestALineOfALaterMinorIsAVersionGap: the export counts a 1.1 finding as a
// gap of unsupported_version and goes on to the report that closes it; the
// readers and the writer refuse the log as of a version they do not read,
// never as damaged.
func TestALineOfALaterMinorIsAVersionGap(t *testing.T) {
	dir, _ := singleWithTail(t, laterWrite(t, "1.1"))
	x := exportLog(t, dir, exportQuery("", 10))
	if got := types(x); got != "header finding_record supervise_report gap supervise_report trailer" {
		t.Fatalf("export: %s", got)
	}
	if x[3].Reason != gapVersion || !trailerOf(t, x).EndReached {
		t.Errorf("the 1.1 line: %+v, trailer %+v; want a gap of %s", x[3], trailerOf(t, x), gapVersion)
	}
	_, err := ReadFile(filepath.Join(dir, FileName))
	refusedAsVersion(t, "ReadFile", err, "1.1")

	seg := logDir(t)
	rawLive(t, seg, line(t, findingRecord(finding(idA, confirmed, "repeated_denial")))+line(t, writtenReport(1))+laterWrite(t, "1.1"))
	_, err = ReadDir(seg)
	refusedAsVersion(t, "ReadDir", err, "1.1")
	_, err = ReadLog(seg)
	refusedAsVersion(t, "ReadLog", err, "1.1")
	refusedAsVersion(t, "Open", openLogAndClose(seg), "1.1")
	var out bytes.Buffer
	if _, err := ExportDir(seg, exportQuery("", 10), &out); err != nil || !strings.Contains(out.String(), `"reason":"unsupported_version"`) {
		t.Errorf("ExportDir = %v: %s; want a gap of unsupported_version", err, out.String())
	}
}

// TestALineOfAnotherMajorIsRefusedNamingIt: a 2.0 line is refused by the
// readers, the writer and the export as of a version this build does not
// read, naming 2.0; a 0.6 line stays damage.
func TestALineOfAnotherMajorIsRefusedNamingIt(t *testing.T) {
	dir, _ := singleWithTail(t, laterWrite(t, "2.0"))
	_, err := ReadFile(filepath.Join(dir, FileName))
	refusedAsVersion(t, "ReadFile", err, "2.0")
	var out bytes.Buffer
	_, err = ExportFile(filepath.Join(dir, FileName), exportQuery("", 10), &out)
	refusedAsVersion(t, "ExportFile", err, "2.0")
	if out.Len() != 0 {
		t.Errorf("a refused export wrote %d bytes", out.Len())
	}
	seg := logDir(t)
	rawLive(t, seg, laterWrite(t, "2.0"))
	refusedAsVersion(t, "Open", openLogAndClose(seg), "2.0")

	old, _ := singleWithTail(t, laterWrite(t, "0.6"))
	if _, err := ReadFile(filepath.Join(old, FileName)); !errors.Is(err, ErrDamaged) || errors.Is(err, ErrVersion) {
		t.Errorf("a 0.6 line: ReadFile = %v, want ErrDamaged", err)
	}
}

func refusedAsVersion(t *testing.T, what string, err error, version string) {
	t.Helper()
	if !errors.Is(err, ErrVersion) || errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), version) {
		t.Errorf("%s = %v; want ErrVersion naming %s, not ErrDamaged", what, err, version)
	}
}

// TestACursorOfThePreviousReleaseResumesAfterA10Write: an export's cursor
// over a log of older lines starts the next export at the 1.0 write after
// them.
func TestACursorOfThePreviousReleaseResumesAfterA10Write(t *testing.T) {
	dir := logDir(t)
	body, _ := olderWrites(t)
	singleFile(t, dir, headerWith(t, headerA)+body)
	first := exportLog(t, dir, exportQuery("", 100))
	cursor := trailerOf(t, first).NextCursor
	if !trailerOf(t, first).EndReached {
		t.Fatalf("the older log: trailer %+v", trailerOf(t, first))
	}
	appendTo(t, filepath.Join(dir, FileName), line(t, findingRecord(at(finding(idC, confirmed, "repeated_denial"), SchemaVersion10)))+
		line(t, reportRecord(reportAt(writtenReport(1).GetSuperviseReport(), SchemaVersion10))))
	next := exportLog(t, dir, exportQuery(cursor, 100))
	if ids := findingIDs(t, next); types(next) != "header finding_record supervise_report trailer" || len(ids) != 1 || ids[0] != idC {
		t.Errorf("after the cursor: %s with ids %v; want idC's write alone", types(next), ids)
	}
}

// TestASealedSegmentStaysAsSealedAfterA10Write: the sealed segments of
// older writes keep their bytes and their manifest entries when a 1.0 write
// seals the next.
func TestASealedSegmentStaysAsSealedAfterA10Write(t *testing.T) {
	dir := logDir(t)
	c := threeSegments(t, dir, writeSize(t))
	c.MaxBytes = 4 * c.SegmentBytes
	l, err := Open(c)
	mustDo(t, err)
	before := l.Manifest().Segments
	files := sealedBytes(t, dir, before)
	got, err := l.Write(bg, []*findingv1.FindingRecord{at(finding(idD, confirmed, "repeated_denial"), SchemaVersion10)}, reportAt(report(), SchemaVersion10))
	if err != nil || got.Written != 1 {
		t.Fatalf("a 1.0 write = %+v, %v", got, err)
	}
	after := l.Manifest().Segments
	mustDo(t, l.Close())
	if len(after) != len(before)+1 || !reflect.DeepEqual(after[:len(before)], before) {
		t.Errorf("the sealed segments were\n%+v\nand are\n%+v", before, after)
	}
	if again := sealedBytes(t, dir, before); !reflect.DeepEqual(again, files) {
		t.Error("a sealed segment's bytes changed")
	}
}

const idD = "fnd-00000000000000000000000000000004"

func sealedBytes(t *testing.T, dir string, segs []segmentlog.Segment) [][]byte {
	t.Helper()
	if len(segs) == 0 {
		t.Fatal("no segment sealed")
	}
	var out [][]byte
	for _, s := range segs {
		b, err := os.ReadFile(filepath.Join(dir, s.File)) //nolint:gosec // G304: the test's own log
		mustDo(t, err)
		out = append(out, b)
	}
	return out
}
