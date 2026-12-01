//go:build unix

package observelog

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// handSealed makes the log in dir and gives it, by hand, a sealed segment 1
// holding sealed and, unless live is empty, a live segment holding live; the
// manifest names the segment as a seal would.
func handSealed(t *testing.T, dir, sealed, live string) {
	t.Helper()
	mustDo(t, openLogAndClose(dir))
	lines := strings.SplitAfter(strings.TrimSuffix(sealed, "\n"), "\n")
	lines[len(lines)-1] += "\n"
	first, last := sha256.Sum256([]byte(lines[0])), sha256.Sum256([]byte(lines[len(lines)-1]))
	segment := fmt.Sprintf(`"segments":[{"seq":1,"state":"sealed","lines":%d,"bytes":%d,"first_line_sha256":"%x",`+
		`"last_line_sha256":"%x","sealed_at":"2026-10-04T10:00:00Z"}]`, len(lines), len(sealed), first, last)
	manifest := filepath.Join(dir, segmentlog.ManifestName)
	raw := string(contents(t, manifest))
	if !strings.Contains(raw, `"segments":[]`) {
		t.Fatalf("the manifest of a new log names segments: %s", raw)
	}
	writeFile(t, manifest, strings.Replace(raw, `"segments":[]`, segment, 1))
	writeFile(t, filepath.Join(dir, "segment-00000001.jsonl"), sealed)
	if live != "" {
		writeFile(t, livePath(dir), live)
	}
}

// TestARecordOfAnotherProjectInALogIsDamage: a report of another project,
// put in the live segment, refuses the writer and the reader.
func TestARecordOfAnotherProjectInALogIsDamage(t *testing.T) {
	other := report("2026-10-04T10:05:00Z")
	other.ProjectId = "project-b"
	dir := logDir(t)
	rawLive(t, dir, string(importReportLine(t, other)))
	if l, err := Open(cfg(dir)); !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrBinding) || l != nil {
		t.Errorf("Open = %v, %v; want ErrDamaged for ErrBinding", l, err)
	}
	if _, err := ReadLog(dir); !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrBinding) {
		t.Errorf("ReadLog = %v; want ErrDamaged for ErrBinding", err)
	}
}

// TestADroppedSegmentIsCountedGone: a manifest whose first segment's
// tombstone was dropped counts it gone, to the reader and to the export.
func TestADroppedSegmentIsCountedGone(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	manifest := filepath.Join(dir, segmentlog.ManifestName)
	writeFile(t, manifest, strings.Replace(string(contents(t, manifest)), `"dropped":0`, `"dropped":1`, 1))
	c, err := ReadLog(dir)
	if err != nil || c.Pruned != 1 || len(c.Records) != 2 {
		t.Errorf("ReadLog = %d records, %d gone, %v; want 2 records and 1 gone", len(c.Records), c.Pruned, err)
	}
	x, err := exportOf(t, dir, Query{Limit: 10})
	if err != nil || x.header["pruned_before"] != float64(1) {
		t.Errorf("the export's header = %v, %v; want pruned_before 1", x.header, err)
	}
}

// TestAWriteNoLaterReportClosesInASealedSegmentIsDamage: an observation that
// ends sealed segment 1 with no import report after it refuses the reader
// and the writer; with its report the live segment's first line, the reader
// reads one write across the two segments.
func TestAWriteNoLaterReportClosesInASealedSegmentIsDamage(t *testing.T) {
	open := string(observationLine(t, observation(spanA, "read_file", "2026-10-04T10:05:00Z")))
	dir := logDir(t)
	handSealed(t, dir, open, "")
	if _, err := ReadLog(dir); !errors.Is(err, ErrDamaged) {
		t.Errorf("ReadLog of a sealed segment ending in a write no report closes = %v, want ErrDamaged", err)
	}
	if l, err := Open(cfg(dir)); !errors.Is(err, ErrDamaged) || l != nil {
		t.Errorf("Open of a sealed segment ending in a write no report closes = %v, %v; want ErrDamaged", l, err)
	}
	across := logDir(t)
	handSealed(t, across, open, string(importReportLine(t, report("2026-10-04T10:05:00Z"))))
	c, err := ReadLog(across)
	if err != nil || len(c.Records) != 2 || c.Unclosed {
		t.Errorf("ReadLog of a write whose report is in the next segment = %d records, unclosed %v, %v; want 2 and closed",
			len(c.Records), c.Unclosed, err)
	}
}

// TestAnExportStopsBeforeARecordOfAnotherProject: a report of another
// project after one of the log's own, in a live segment no writer bound to
// the log leaves, stops the export before it: no trailer, and nothing of
// that record, is written.
func TestAnExportStopsBeforeARecordOfAnotherProject(t *testing.T) {
	other := report("2026-10-04T10:06:00Z")
	other.ProjectId = "project-b"
	dir := logDir(t)
	rawLive(t, dir, string(importReportLine(t, report("2026-10-04T10:05:00Z")))+string(importReportLine(t, other)))
	var out bytes.Buffer
	_, err := ExportLog(dir, Query{Limit: 10}, &out)
	if !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrBinding) {
		t.Errorf("an export reaching a record of another project = %v, want ErrDamaged for ErrBinding", err)
	}
	if bytes.Contains(out.Bytes(), []byte("project-b")) || bytes.Contains(out.Bytes(), []byte(`"type":"trailer"`)) {
		t.Errorf("the export wrote the record of another project or a trailer:\n%s", out.String())
	}
}

// cutReader is a log read as its manifest named it, each of whose segments
// opens one byte shorter than it was named: a live one a writer's open cut
// after the read, or a sealed one damaged.
type cutReader struct{ recordlog.Reader }

type cutContent struct{ *io.SectionReader }

func (cutContent) Close() error { return nil }

func (cutReader) Open(s recordlog.Segment) (recordlog.Content, error) {
	return cutContent{io.NewSectionReader(strings.NewReader(strings.Repeat("x", 64)), 0, max(s.Bytes-1, 0))}, nil
}

// TestALiveSegmentShorterThanReadHasMoved: a live segment that opens shorter
// than the manifest's read named it was cut by a writer's open since, and is
// read again; a sealed one is damage.
func TestALiveSegmentShorterThanReadHasMoved(t *testing.T) {
	live := recordlog.Manifest{Live: recordlog.Segment{Seq: 1, State: recordlog.StateLive, Lines: 1, Bytes: 10, File: segmentlog.LiveName}}
	if _, _, _, err := openSegments(cutReader{}, live); !errors.Is(err, recordlog.ErrMoved) || errors.Is(err, ErrDamaged) {
		t.Errorf("a live segment opened shorter = %v, want recordlog.ErrMoved", err)
	}
	sealed := recordlog.Manifest{Segments: []recordlog.Segment{{Seq: 1, State: recordlog.StateSealed, Lines: 1, Bytes: 10,
		File: "segment-00000001.jsonl"}}, Live: recordlog.Segment{Seq: 2, State: recordlog.StateLive}}
	if _, _, _, err := openSegments(cutReader{}, sealed); !errors.Is(err, ErrDamaged) {
		t.Errorf("a sealed segment opened shorter = %v, want ErrDamaged", err)
	}
}

// TestSegmentsNoManifestNamesAreDamage: a directory holding the live segment
// or a sealed one and no manifest is damage, never a directory with no log.
func TestSegmentsNoManifestNamesAreDamage(t *testing.T) {
	for _, name := range []string{segmentlog.LiveName, "segment-00000001.jsonl"} {
		dir := logDir(t)
		writeFile(t, filepath.Join(dir, name), string(importReportLine(t, report("2026-10-04T10:05:00Z"))))
		if _, err := ReadDir(dir); !errors.Is(err, ErrDamaged) || errors.Is(err, ErrNoLog) {
			t.Errorf("ReadDir of a directory holding %s alone = %v, want ErrDamaged", name, err)
		}
	}
}

// TestSegmentsBesideTheSingleFileAreDamage: a directory holding the
// single-file log and a segment no manifest names is a log of segments that
// lost its manifest beside it, damage to the reader and to an export of the
// single file by its path; the single file alone still reads and exports.
func TestSegmentsBesideTheSingleFileAreDamage(t *testing.T) {
	for _, name := range []string{segmentlog.LiveName, "segment-00000001.jsonl"} {
		dir := logDir(t)
		l := openLog(t, dir)
		write(t, l, report("2026-10-04T10:00:00Z"), observation(spanA, "search_docs", "2026-10-04T10:00:00Z"))
		mustDo(t, l.Close())
		if name != segmentlog.LiveName {
			mustDo(t, os.Rename(livePath(dir), filepath.Join(dir, name)))
		}
		mustDo(t, os.Remove(filepath.Join(dir, segmentlog.ManifestName)))
		single := filepath.Join(dir, FileName)
		writeFile(t, single, "")
		c, err := ReadDir(dir)
		if !errors.Is(err, ErrDamaged) || !strings.Contains(fmt.Sprint(err), "no manifest names them") {
			t.Errorf("ReadDir of the single file beside %s = %d records, %v; want ErrDamaged naming the segments", name, len(c.Records), err)
		}
		var out bytes.Buffer
		if _, err := ExportPath(single, Query{Limit: 10}, &out); !errors.Is(err, ErrDamaged) || out.Len() != 0 {
			t.Errorf("ExportPath of the single file beside %s = %v, %d bytes written; want ErrDamaged and nothing", name, err, out.Len())
		}
	}
	made := logDir(t)
	write(t, openLog(t, made), report("2026-10-04T10:05:00Z"), observation(spanA, "read_file", "2026-10-04T10:05:00Z"))
	alone := filepath.Join(logDir(t), FileName)
	writeFile(t, alone, string(contents(t, livePath(made))))
	if c, err := ReadDir(filepath.Dir(alone)); err != nil || len(c.Records) != 2 {
		t.Errorf("ReadDir of the single file alone = %d records, %v; want its write", len(c.Records), err)
	}
	exportsTheSingleFile(t, alone)
}

// TestTheLiveSegmentsLockAloneHoldsTheLog: with the directory's lock and
// segments.lock free, a lock on the live segment alone, as a writer of
// another build takes it, makes a reader find the log held and refuses a
// second writer.
func TestTheLiveSegmentsLockAloneHoldsTheLog(t *testing.T) {
	dir := logDir(t)
	l := openLog(t, dir)
	write(t, l, report("2026-10-04T10:05:00Z"))
	mustDo(t, l.Close())
	f, err := os.Open(livePath(dir))
	mustDo(t, err)
	t.Cleanup(func() { _ = f.Close() })
	mustDo(t, segmentlog.Lock(f))
	v, err := segmentlog.Inspect(recordConfig(dir))
	mustDo(t, err)
	if held, err := v.Holding().Held(); err != nil || !held {
		t.Errorf("Holding with the live segment's lock alone held = %v, %v; want held", held, err)
	}
	if second, err := Open(cfg(dir)); !errors.Is(err, ErrLocked) || second != nil {
		t.Errorf("an open with the live segment's lock alone held = %v, %v; want ErrLocked", second, err)
	}
}

// TestACursorAtASealedSegmentsEndMovesOnOnlyOnItsLastLine: a cursor at the
// end of segment 1 whose line digest is not that of the segment's last line
// is refused as changed, never moved on to segment 2.
func TestACursorAtASealedSegmentsEndMovesOnOnlyOnItsLastLine(t *testing.T) {
	dir := logDir(t)
	threeSegments(t, dir, writeSize(t))
	x, err := exportOf(t, dir, Query{Limit: 10})
	mustDo(t, err)
	cursor, _ := x.trailer["next_cursor"].(string)
	if x.trailer["end_reached"] != false || len(x.records) != 2 {
		t.Fatalf("the export of segment 1 = %d records, trailer %v", len(x.records), x.trailer)
	}
	if _, err := exportOf(t, dir, Query{After: cursor, Limit: 10}); err != nil {
		t.Fatalf("the cursor at segment 1's end = %v", err)
	}
	parts := strings.Split(cursor, ":")
	parts[3] = strings.Repeat("0", 64)
	if _, err := exportOf(t, dir, Query{After: strings.Join(parts, ":"), Limit: 10}); !errors.Is(err, ErrCursorChanged) {
		t.Errorf("a cursor at segment 1's end naming another line = %v, want ErrCursorChanged", err)
	}
}

// TestBytesNoNewlineEndsInTheLiveSegmentAreAfterTheSealedOne: a live segment
// holding only a line part written follows the sealed segment, so the export
// of that segment has not reached the end, and the next one reports them.
func TestBytesNoNewlineEndsInTheLiveSegmentAreAfterTheSealedOne(t *testing.T) {
	dir := logDir(t)
	size := writeSize(t)
	c := cfg(dir)
	c.SegmentBytes, c.MaxBytes = size, 3*size
	l, err := Open(c)
	mustDo(t, err)
	for _, span := range []string{spanA, spanB} {
		write(t, l, report("2026-10-04T10:05:00Z"), observation(span, "read_file", "2026-10-04T10:05:00Z"))
	}
	mustDo(t, l.Close())
	mustDo(t, os.Truncate(livePath(dir), 5))
	x, err := exportOf(t, dir, Query{Limit: 10})
	mustDo(t, err)
	if x.trailer["end_reached"] != false {
		t.Fatalf("the export of segment 1 says the end was reached: %v", x.trailer)
	}
	x, err = exportOf(t, dir, Query{After: x.trailer["next_cursor"].(string), Limit: 10})
	mustDo(t, err)
	if x.trailer["end_reached"] != true || x.trailer["tail_bytes"] != float64(5) {
		t.Errorf("the export after segment 1 = trailer %v, want the end reached and 5 bytes of tail", x.trailer)
	}
}
