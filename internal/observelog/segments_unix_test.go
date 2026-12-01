//go:build unix

package observelog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// spanC is a third span, so three writes of one observation each.
const spanC = "c7ad6b7169203331"

// writeSize is the bytes one write of span's observation and a report takes,
// measured on a log of its own.
func writeSize(t *testing.T) int64 {
	t.Helper()
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	return int64(len(contents(t, livePath(dir))))
}

// threeSegments is a log in dir whose segment bound holds one write, given
// a write each of spanA, spanB and spanC: two sealed segments and the live
// one.
func threeSegments(t *testing.T, dir string, size int64) Config {
	t.Helper()
	c := cfg(dir)
	c.SegmentBytes, c.MaxBytes = size, 3*size
	l, err := Open(c)
	mustDo(t, err)
	for _, span := range []string{spanA, spanB, spanC} {
		write(t, l, report("2026-10-04T10:05:00Z"), observation(span, "read_file", "2026-10-04T10:05:00Z"))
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

func exportOf(t *testing.T, dir string, q Query) (exported, error) {
	t.Helper()
	var out bytes.Buffer
	if _, err := ExportLog(dir, q, &out); err != nil {
		return exported{}, err
	}
	var x exported
	for _, line := range bytes.Split(bytes.TrimSuffix(out.Bytes(), []byte("\n")), []byte("\n")) {
		var m map[string]any
		mustDo(t, json.Unmarshal(line, &m))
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
		x, err := exportOf(t, dir, Query{After: cursor, Limit: 1})
		mustDo(t, err)
		if x.header["version"] != "0.2" || x.header["pruned_before"] != float64(0) {
			t.Fatalf("the header = %v, want version 0.2 naming pruned_before 0", x.header)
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
	if types["observation"] != 3 || types["import_report"] != 3 || len(types) != 2 {
		t.Errorf("the exports wrote %v, want 3 observations and 3 import reports", types)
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
	x, err := exportOf(t, dir, Query{Limit: 1})
	mustDo(t, err)
	cursor := x.trailer["next_cursor"].(string)
	if _, err := exportOf(t, dir, Query{After: cursor, Limit: 1}); err != nil {
		t.Fatalf("before the prune the cursor = %v", err)
	}
	if _, err := segmentlog.Prune(dir, 1, 1<<16, time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := exportOf(t, dir, Query{After: cursor, Limit: 1}); !errors.Is(err, ErrCursorExpired) {
		t.Errorf("after the prune the cursor = %v, want ErrCursorExpired", err)
	}
	x, err = exportOf(t, dir, Query{Limit: 10})
	mustDo(t, err)
	if x.header["pruned_before"] != float64(1) || len(x.records) != 2 {
		t.Errorf("the export after the prune = %v with %d records, want pruned_before 1 and the second write", x.header, len(x.records))
	}
	c, err := ReadDir(dir)
	if err != nil || c.Pruned != 1 || len(c.Records) != 4 {
		t.Errorf("ReadDir = %d records, %d pruned, %v; want 4 records and 1 pruned", len(c.Records), c.Pruned, err)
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
	x, err := exportOf(t, a, Query{Limit: 1})
	mustDo(t, err)
	cursor := x.trailer["next_cursor"].(string)
	if _, err := exportOf(t, a, Query{After: cursor, Limit: 1}); err != nil {
		t.Fatalf("the cursor in its own log = %v", err)
	}
	if _, err := exportOf(t, b, Query{After: cursor, Limit: 1}); !errors.Is(err, ErrCursorOtherFile) {
		t.Errorf("the cursor in another log = %v, want ErrCursorOtherFile", err)
	}
	mustDo(t, os.RemoveAll(a))
	mustDo(t, os.Mkdir(a, 0o700))
	threeSegments(t, a, size)
	if _, err := exportOf(t, a, Query{After: cursor, Limit: 1}); !errors.Is(err, ErrCursorOtherFile) {
		t.Errorf("the cursor in the log made again = %v, want ErrCursorOtherFile", err)
	}
}

// TestADuplicateAcrossASealAndAReopenIsWrittenOnce: the first write is in a
// sealed segment when the log is opened again and the observation resent;
// once that segment is pruned, the resend is written again.
func TestADuplicateAcrossASealAndAReopenIsWrittenOnce(t *testing.T) {
	dir := logDir(t)
	c := threeSegments(t, dir, writeSize(t))
	c.MaxBytes = 4 * c.SegmentBytes
	l, err := Open(c)
	mustDo(t, err)
	if got := write(t, l, report("2026-10-04T11:00:00Z"), observation(spanA, "read_file", "2026-10-04T11:00:00Z")); got != (Written{Duplicates: 1}) {
		t.Errorf("the resend after a seal and a reopen = %+v, want a duplicate", got)
	}
	mustDo(t, l.Close())
	if _, err := segmentlog.Prune(dir, 1, 1<<16, time.Now); err != nil {
		t.Fatal(err)
	}
	l, err = Open(c)
	mustDo(t, err)
	if got := write(t, l, report("2026-10-04T11:01:00Z"), observation(spanA, "read_file", "2026-10-04T11:01:00Z")); got != (Written{Observations: 1}) {
		t.Errorf("the resend after its segment was pruned = %+v, want it written", got)
	}
	mustDo(t, l.Close())
	got, err := ReadLog(dir)
	mustDo(t, err)
	n := 0
	for _, r := range got.Records {
		if r.GetObservation().GetObservationId() == idA {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the log read holds %d observations of the first span, want 1", n)
	}
}

// TestALogIsBoundToOneTenantAndProject: a log made for one project refuses
// an open for another, and a record of another.
func TestALogIsBoundToOneTenantAndProject(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	other := report("2026-10-04T10:05:00Z")
	other.ProjectId = "project-b"
	if _, err := l.Write(bg, nil, other); !errors.Is(err, ErrBinding) {
		t.Errorf("a report of another project = %v, want ErrBinding", err)
	}
	o := observation(spanA, "read_file", "2026-10-04T10:05:00Z")
	o.ProjectId = "project-b"
	o.ObservationId = observe.ObservationID("tenant-a", "project-b", "agent-runtime", traceID, spanA)
	if _, err := l.Write(bg, []*observev1.Observation{o}, report("2026-10-04T10:05:00Z")); !errors.Is(err, ErrBinding) {
		t.Errorf("an observation of another project = %v, want ErrBinding", err)
	}
	if _, err := l.Write(bg, nil, report("2026-10-04T10:05:00Z")); err != nil {
		t.Fatalf("a report of the log's project = %v", err)
	}
	if _, err := l.Write(bg, nil, other); !errors.Is(err, ErrBinding) {
		t.Errorf("after a write, a report of another project = %v, want ErrBinding", err)
	}
	mustDo(t, l.Close())
	c := cfg(dir)
	c.Project = "project-b"
	if l, err := Open(c); !errors.Is(err, recordlog.ErrBinding) || l != nil {
		t.Errorf("an open for another project = %v, %v; want recordlog.ErrBinding", l, err)
	}
	m, err := segmentlog.Inspect(recordConfig(dir))
	mustDo(t, err)
	if got := m.Manifest(); got.Project != "project-a" || len(got.LogID) != len("log-")+32 {
		t.Errorf("the manifest names project %q and log id %q", got.Project, got.LogID)
	}
}

// TestTheSingleFileIsReadAndExportedAndNeverWritten: a directory holding
// observations.jsonl is read and exported as before, and refused to a
// writer, which writes nothing there.
func TestTheSingleFileIsReadAndExportedAndNeverWritten(t *testing.T) {
	made := logDir(t)
	write(t, openLog(t, made), report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	dir := logDir(t)
	single := filepath.Join(dir, FileName)
	writeFile(t, single, string(contents(t, livePath(made))))
	if l, err := Open(cfg(dir)); !errors.Is(err, ErrSingleFile) || l != nil {
		t.Errorf("Open of the single file's directory = %v, %v; want ErrSingleFile", l, err)
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 1 {
		t.Errorf("the refused open left %v, %v", names, err)
	}
	c, err := ReadDir(dir)
	if err != nil || len(c.Records) != 2 || c.Pruned != 0 {
		t.Errorf("ReadDir of the single file = %d records, %v", len(c.Records), err)
	}
	exportsTheSingleFile(t, single)
}

// exportsTheSingleFile checks that the single-file log at single, of one
// write of one observation, is exported whole at version 0.2.
func exportsTheSingleFile(t *testing.T, single string) {
	t.Helper()
	var out bytes.Buffer
	if tr, err := ExportPath(single, Query{Limit: 10}, &out); err != nil || !tr.EndReached || tr.Counts["observation"] != 1 {
		t.Errorf("ExportPath of the single file = %+v, %v", tr, err)
	}
	if !bytes.Contains(out.Bytes(), []byte(`"version":"0.2"`)) || !bytes.Contains(out.Bytes(), []byte(`"pruned_before":0`)) {
		t.Errorf("the single file's export header is not 0.2 naming pruned_before: %.200s", out.String())
	}
}

// TestReadDirReadsOneFormOfLog: a directory holding neither form is no log,
// and one holding both is damaged, to ReadDir and to an export of the
// single file by its path.
func TestReadDirReadsOneFormOfLog(t *testing.T) {
	if _, err := ReadDir(logDir(t)); !errors.Is(err, ErrNoLog) {
		t.Errorf("ReadDir of an empty directory = %v, want ErrNoLog", err)
	}
	both := logDir(t)
	write(t, openLog(t, both), report("2026-10-04T10:05:00Z"))
	writeFile(t, filepath.Join(both, FileName), "")
	if _, err := ReadDir(both); !errors.Is(err, ErrDamaged) {
		t.Errorf("ReadDir of a directory holding both forms = %v, want ErrDamaged", err)
	}
	var out bytes.Buffer
	_, err := ExportPath(filepath.Join(both, FileName), Query{Limit: 10}, &out)
	if !errors.Is(err, ErrDamaged) || !strings.Contains(fmt.Sprint(err), "holds the single-file log and a log of segments") || out.Len() != 0 {
		t.Errorf("ExportPath of the single file beside a log of segments = %v, %d bytes written; want ErrDamaged naming both forms and nothing", err, out.Len())
	}
}

// TestTheDirectoryLockRefusesASecondWriterWithSegmentsLockUnlinked: with
// segments.lock unlinked under the first writer, the lock that writer holds
// on the directory still refuses a second one.
func TestTheDirectoryLockRefusesASecondWriterWithSegmentsLockUnlinked(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, report("2026-10-04T10:05:00Z"))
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
	write(t, l, report("2026-10-04T10:05:00Z"))
	mustDo(t, os.Remove(filepath.Join(dir, segmentlog.LockName)))
	v, err := segmentlog.Inspect(recordConfig(dir))
	mustDo(t, err)
	if held, err := v.Holding().Held(); err != nil || !held {
		t.Errorf("Holding with segments.lock unlinked = %v, %v; want held", held, err)
	}
}
