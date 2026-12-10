//go:build unix

package findinglog

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// idC is a third finding id, so three writes of one finding each, each the
// same number of bytes.
const idC = "fnd-00000000000000000000000000000003"

// writeSize is the bytes one write of one finding and its report takes,
// measured on a log of its own.
func writeSize(t *testing.T) int64 {
	t.Helper()
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, finding(idA, confirmed, "repeated_denial"))
	mustDo(t, l.Close())
	return int64(len(contents(t, livePath(dir))))
}

// threeSegments is a log in dir whose segment bound holds one write, given
// a write each of idA, idB and idC: two sealed segments and the live one.
func threeSegments(t *testing.T, dir string, size int64) Config {
	t.Helper()
	c := cfg(dir)
	c.SegmentBytes, c.MaxBytes = size, 3*size
	l, err := Open(c)
	mustDo(t, err)
	for _, id := range []string{idA, idB, idC} {
		write(t, l, finding(id, confirmed, "repeated_denial"))
	}
	if sealed, _ := l.Manifest().Counts(); sealed != 2 {
		t.Fatalf("%d segments sealed, want 2", sealed)
	}
	mustDo(t, l.Close())
	return c
}

// exported is one export's records, decoded.
type exported struct {
	header  map[string]any
	records []map[string]any
	trailer map[string]any
}

func exportOf(t *testing.T, dir string, q ExportQuery) (exported, error) {
	t.Helper()
	var out bytes.Buffer
	if _, err := ExportDir(dir, q, &out); err != nil {
		if out.Len() != 0 {
			t.Errorf("a refused export wrote %d bytes", out.Len())
		}
		return exported{}, err
	}
	var x exported
	for _, l := range bytes.Split(bytes.TrimSuffix(out.Bytes(), []byte("\n")), []byte("\n")) {
		var m map[string]any
		mustDo(t, json.Unmarshal(l, &m))
		switch m["type"] {
		case "header":
			x.header = m
		case "trailer":
			x.trailer = m
		default:
			x.records = append(x.records, m)
		}
	}
	return x, nil
}

// TestTheLogSealsAtItsSegmentBoundAndRefusesAtItsOwn: the segment bound is
// one write and the log's two, so the second write seals the first and the
// third, which would need a third segment, is refused until an operator
// prunes the first; with a bound of three writes the third is written.
func TestTheLogSealsAtItsSegmentBoundAndRefusesAtItsOwn(t *testing.T) {
	size := writeSize(t)
	for _, c := range []struct {
		most int64
		want error
	}{{2 * size, recordlog.ErrBudget}, {3 * size, nil}} {
		dir := logDir(t)
		bounded := cfg(dir)
		bounded.SegmentBytes, bounded.MaxBytes = size, c.most
		l, err := Open(bounded)
		mustDo(t, err)
		for _, id := range []string{idA, idB} {
			if got := write(t, l, finding(id, confirmed, "repeated_denial")); got.Written != 1 {
				t.Fatalf("bound %d: the write of %s = %+v", c.most, id, got)
			}
		}
		if sealed, _ := l.Manifest().Counts(); sealed != 1 {
			t.Errorf("bound %d: %d segments sealed after two writes, want 1", c.most, sealed)
		}
		_, err = l.Write(bg, []*findingv1alpha1.FindingRecord{finding(idC, confirmed, "repeated_denial")}, report())
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("bound %d: the third write = %v, want %v", c.most, err, c.want)
		}
		if c.want == nil {
			mustDo(t, l.Close())
			continue
		}
		if got := l.Manifest().Retained; got != 2*size {
			t.Errorf("bound %d: the refused write left %d bytes retained, want %d", c.most, got, 2*size)
		}
		mustDo(t, l.Close())
		if _, err := segmentlog.Prune(dir, 1, MaxLineBytes, time.Now); err != nil {
			t.Fatalf("prune = %v", err)
		}
		l, err = Open(bounded)
		mustDo(t, err)
		if got := write(t, l, finding(idC, confirmed, "repeated_denial")); got.Written != 1 {
			t.Errorf("after the prune the third write = %+v", got)
		}
		mustDo(t, l.Close())
	}
}

// TestTheDefaultBoundsAreTheObservationLogs: 64 MiB segments, 1 GiB of
// segments not pruned.
func TestTheDefaultBoundsAreTheObservationLogs(t *testing.T) {
	if DefaultSegmentBytes != 64<<20 || DefaultMaxBytes != 1<<30 {
		t.Errorf("the default bounds are %d and %d", DefaultSegmentBytes, DefaultMaxBytes)
	}
}

// TestAnExportCutAtEveryRecordWritesEveryRecordOnce: three writes in three
// segments, exported one record at a time, each export after the cursor the
// last one returned, until one reaches the end.
func TestAnExportCutAtEveryRecordWritesEveryRecordOnce(t *testing.T) {
	dir := logDir(t)
	threeSegments(t, dir, writeSize(t))
	seen := map[string]int{}
	types := map[string]int{}
	cursor := ""
	for range 20 {
		x, err := exportOf(t, dir, ExportQuery{After: cursor, Limit: 1})
		mustDo(t, err)
		if x.header["version"] != "0.3" || x.header["pruned_before"] != float64(0) || x.trailer["identity"] != "log_id" {
			t.Fatalf("the header = %v and trailer = %v, want version 0.3 naming pruned_before 0, identity log_id", x.header, x.trailer)
		}
		for _, r := range x.records {
			types[r["type"].(string)]++
			seen[r["cursor"].(string)]++
		}
		if x.trailer["end_reached"] == true {
			break
		}
		cursor = x.trailer["next_cursor"].(string)
	}
	if types["finding_record"] != 3 || types["supervise_report"] != 3 || len(types) != 2 {
		t.Errorf("the exports wrote %v, want 3 findings and 3 reports", types)
	}
	for c, n := range seen {
		if n != 1 {
			t.Errorf("the record at %s was written %d times", c, n)
		}
	}
}

// TestACursorOfAPrunedSegmentIsExpired: a cursor into the first segment
// reads on until it is pruned; then it is refused as expired, and an export
// with no cursor starts at the first segment left, naming one pruned before.
func TestACursorOfAPrunedSegmentIsExpired(t *testing.T) {
	dir := logDir(t)
	threeSegments(t, dir, writeSize(t))
	x, err := exportOf(t, dir, ExportQuery{Limit: 1})
	mustDo(t, err)
	cursor := x.trailer["next_cursor"].(string)
	if _, err := exportOf(t, dir, ExportQuery{After: cursor, Limit: 1}); err != nil {
		t.Fatalf("before the prune the cursor = %v", err)
	}
	if _, err := segmentlog.Prune(dir, 1, MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := exportOf(t, dir, ExportQuery{After: cursor, Limit: 1}); !errors.Is(err, ErrCursorExpired) {
		t.Errorf("after the prune the cursor = %v, want ErrCursorExpired", err)
	}
	x, err = exportOf(t, dir, ExportQuery{Limit: 10})
	mustDo(t, err)
	if x.header["pruned_before"] != float64(1) || len(x.records) != 2 {
		t.Errorf("the export after the prune = %v with %d records, want pruned_before 1 and the second write", x.header, len(x.records))
	}
	c, err := ReadDir(dir)
	if err != nil || c.Pruned != 1 || len(c.Records) != 4 || len(c.Lines) != 4 {
		t.Errorf("ReadDir = %d records, %d lines, %d pruned, %v; want 4 records and 1 pruned", len(c.Records), len(c.Lines), c.Pruned, err)
	}
}

// TestACursorOfAnotherLogIsRefused: two logs written alike hold the same
// lines, so only their log ids tell their cursors apart; a log made again in
// the same directory is another log too.
func TestACursorOfAnotherLogIsRefused(t *testing.T) {
	size := writeSize(t)
	a, b := logDir(t), logDir(t)
	threeSegments(t, a, size)
	threeSegments(t, b, size)
	x, err := exportOf(t, a, ExportQuery{Limit: 1})
	mustDo(t, err)
	cursor := x.trailer["next_cursor"].(string)
	if _, err := exportOf(t, a, ExportQuery{After: cursor, Limit: 1}); err != nil {
		t.Fatalf("the cursor in its own log = %v", err)
	}
	if _, err := exportOf(t, b, ExportQuery{After: cursor, Limit: 1}); !errors.Is(err, ErrCursorOtherLog) {
		t.Errorf("the cursor in another log = %v, want ErrCursorOtherLog", err)
	}
	mustDo(t, os.RemoveAll(a))
	mustDo(t, os.Mkdir(a, 0o700))
	threeSegments(t, a, size)
	if _, err := exportOf(t, a, ExportQuery{After: cursor, Limit: 1}); !errors.Is(err, ErrCursorOtherLog) {
		t.Errorf("the cursor in the log made again = %v, want ErrCursorOtherLog", err)
	}
}

// TestADuplicateAcrossASealAndAReopenIsWrittenOnce: the first write is in a
// sealed segment when the log is opened again and the finding written
// again; once that segment is pruned, it is written again.
func TestADuplicateAcrossASealAndAReopenIsWrittenOnce(t *testing.T) {
	dir := logDir(t)
	c := threeSegments(t, dir, writeSize(t))
	c.MaxBytes = 4 * c.SegmentBytes
	l, err := Open(c)
	mustDo(t, err)
	if got := write(t, l, finding(idA, confirmed, "repeated_denial")); got.Written != 0 || got.Duplicates != 1 {
		t.Errorf("the finding again after a seal and a reopen = %+v, want a duplicate", got)
	}
	mustDo(t, l.Close())
	if _, err := segmentlog.Prune(dir, 1, MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	l, err = Open(c)
	mustDo(t, err)
	if got := write(t, l, finding(idA, confirmed, "repeated_denial")); got.Written != 1 {
		t.Errorf("the finding again after its segment was pruned = %+v, want it written", got)
	}
	mustDo(t, l.Close())
	n := 0
	for _, r := range readAll(t, dir) {
		if r.GetFindingRecord().GetFinding().GetFindingId() == idA {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the log read holds %d findings of idA, want 1", n)
	}
}

// TestALogIsBoundToOneTenantAndProject: a log made for one project refuses
// an open for another, and a record of another.
func TestALogIsBoundToOneTenantAndProject(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	for name, other := range map[string]func(tenant, project *string){
		"another tenant":  func(tenant, _ *string) { *tenant = "tenant-b" },
		"another project": func(_, project *string) { *project = "project-b" },
	} {
		r := report()
		other(&r.TenantId, &r.ProjectId)
		if _, err := l.Write(bg, nil, r); !errors.Is(err, ErrBinding) {
			t.Errorf("a report of %s = %v, want ErrBinding", name, err)
		}
		f := finding(idA, confirmed, "repeated_denial")
		other(&f.TenantId, &f.ProjectId)
		if _, err := l.Write(bg, []*findingv1alpha1.FindingRecord{f}, report()); !errors.Is(err, ErrBinding) {
			t.Errorf("a finding of %s = %v, want ErrBinding", name, err)
		}
	}
	if b := heldBytes(t, livePath(dir)); len(b) != 0 {
		t.Errorf("the refused writes left %q", b)
	}
	write(t, l, finding(idA, confirmed, "repeated_denial"))
	mustDo(t, l.Close())
	for name, c := range map[string]Config{
		"another project": {Dir: dir, Tenant: "tenant-a", Project: "project-b"},
		"another tenant":  {Dir: dir, Tenant: "tenant-b", Project: "project-a"},
	} {
		if l, err := Open(c); !errors.Is(err, recordlog.ErrBinding) || l != nil {
			t.Errorf("an open for %s = %v, %v; want recordlog.ErrBinding", name, l, err)
		}
	}
	m, err := segmentlog.Inspect(recordConfig(dir))
	mustDo(t, err)
	if got := m.Manifest(); got.Tenant != "tenant-a" || got.Project != "project-a" || !prefixedHex(got.LogID, "log-") {
		t.Errorf("the manifest names tenant %q, project %q and log id %q", got.Tenant, got.Project, got.LogID)
	}
}

// TestARecordOfAnotherProjectInALogIsDamage: a line no writer bound to the
// log leaves, put in its live segment, refuses the writer and the reader.
func TestARecordOfAnotherProjectInALogIsDamage(t *testing.T) {
	other := report()
	other.ProjectId = "project-b"
	dir := logDir(t)
	rawLive(t, dir, line(t, reportRecord(other)))
	if l, err := Open(cfg(dir)); !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrBinding) || l != nil {
		t.Errorf("Open = %v, %v; want ErrDamaged for ErrBinding", l, err)
	}
	if _, err := ReadLog(dir); !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrBinding) {
		t.Errorf("ReadLog = %v; want ErrDamaged for ErrBinding", err)
	}
}

// TestTheSingleFileIsReadAndExportedAndNeverWritten: a directory holding
// findings.jsonl is read and exported as before, and refused to a writer,
// which writes nothing there.
func TestTheSingleFileIsReadAndExportedAndNeverWritten(t *testing.T) {
	dir, _ := singleWithTail(t, "")
	body := singleWrite(t)
	if l, err := Open(cfg(dir)); !errors.Is(err, ErrSingleFile) || l != nil {
		t.Errorf("Open of the single file's directory = %v, %v; want ErrSingleFile", l, err)
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 1 || string(contents(t, filepath.Join(dir, FileName))) != body {
		t.Errorf("the refused open left %v, %v", names, err)
	}
	c, err := ReadDir(dir)
	if err != nil || len(c.Records) != 3 || len(c.Lines) != 3 || c.Pruned != 0 || c.LogID != "" ||
		!bytes.Equal(bytes.Join(c.Lines, nil), []byte(body)) {
		t.Errorf("ReadDir of the single file = %d records, %d lines, log id %q, %v", len(c.Records), len(c.Lines), c.LogID, err)
	}
	singleFileExported(t, dir)
}

// singleFileExported checks the export of the single file in dir: version
// 0.2, naming pruned_before 0 and the file in dir, and its one write.
func singleFileExported(t *testing.T, dir string) {
	t.Helper()
	x, err := exportOf(t, dir, ExportQuery{Limit: 10})
	mustDo(t, err)
	if x.header["version"] != "0.3" || x.header["pruned_before"] != float64(0) || len(x.records) != 2 ||
		x.header["file"] != filepath.Join(dir, FileName) {
		t.Errorf("the single file's export = %v with %d records, want version 0.3 naming pruned_before 0 and its write", x.header, len(x.records))
	}
}

// TestReadDirReadsOneFormOfLog: a directory holding neither form is no log,
// and one holding both is damaged, to the reader and to the export.
func TestReadDirReadsOneFormOfLog(t *testing.T) {
	empty := logDir(t)
	if _, err := ReadDir(empty); !errors.Is(err, ErrNoLog) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadDir of an empty directory = %v, want ErrNoLog", err)
	}
	if _, err := exportOf(t, empty, ExportQuery{Limit: 1}); !errors.Is(err, ErrNoLog) {
		t.Errorf("ExportDir of an empty directory = %v, want ErrNoLog", err)
	}
	both := logDir(t)
	write(t, openLog(t, both), finding(idA, confirmed, "repeated_denial"))
	singleFile(t, both, "")
	if _, err := ReadDir(both); !errors.Is(err, ErrDamaged) {
		t.Errorf("ReadDir of a directory holding both forms = %v, want ErrDamaged", err)
	}
	if _, err := exportOf(t, both, ExportQuery{Limit: 1}); !errors.Is(err, ErrDamaged) {
		t.Errorf("ExportDir of a directory holding both forms = %v, want ErrDamaged", err)
	}
}

// TestReadLogCountsWhatNoReportClosesInTheLiveSegment: the tail is every
// byte past the last report, held only while a writer holds the log.
func TestReadLogCountsWhatNoReportClosesInTheLiveSegment(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, finding(idA, confirmed, "repeated_denial"))
	open := line(t, findingRecord(finding(idB, suspected, "outside")))
	appendTo(t, livePath(dir), open)
	c, err := ReadLog(dir)
	mustDo(t, err)
	if c.Tail != (Tail{Bytes: int64(len(open)), Held: true}) || len(c.Records) != 2 {
		t.Errorf("read under the writer: %d records, tail %+v; want 2 and %d bytes held", len(c.Records), c.Tail, len(open))
	}
	mustDo(t, l.Close())
	c, err = ReadLog(dir)
	mustDo(t, err)
	if c.Tail != (Tail{Bytes: int64(len(open))}) {
		t.Errorf("read with no writer: tail %+v; want %d bytes not held", c.Tail, len(open))
	}
}

// TestTheDirectoryLockRefusesASecondWriterWithSegmentsLockUnlinked: with
// segments.lock unlinked under the first writer, the lock that writer holds
// on the directory still refuses a second one.
func TestTheDirectoryLockRefusesASecondWriterWithSegmentsLockUnlinked(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, finding(idA, confirmed, "repeated_denial"))
	mustDo(t, os.Remove(filepath.Join(dir, segmentlog.LockName)))
	if second, err := Open(cfg(dir)); !errors.Is(err, ErrLocked) || second != nil {
		t.Errorf("a second open with segments.lock unlinked = %v, %v; want ErrLocked", second, err)
	}
}

// TestTheDirectoryLockHoldsTheLogForAReaderWithSegmentsLockUnlinked: with
// segments.lock unlinked under a writer, a reader finds the log held by the
// lock that writer holds on the directory.
func TestTheDirectoryLockHoldsTheLogForAReaderWithSegmentsLockUnlinked(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, finding(idA, confirmed, "repeated_denial"))
	mustDo(t, os.Remove(filepath.Join(dir, segmentlog.LockName)))
	v, err := segmentlog.Inspect(recordConfig(dir))
	mustDo(t, err)
	if held, err := v.Holding().Held(); err != nil || !held {
		t.Errorf("Holding with segments.lock unlinked = %v, %v; want held", held, err)
	}
}
