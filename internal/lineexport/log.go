package lineexport

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/guardana/control/internal/recordlog"
)

// moveRetries bounds how often an export of a log starts again when a seal or
// a prune moved the segment it was opening.
const moveRetries = 3

// LogSource is a log of segments an export reads one segment at a time.
type LogSource struct {
	// Dir is the log's directory; the header names a segment's file in it.
	Dir string
	// Open reads the log as it is now. It is called again when a seal or a
	// prune moved the segment being opened.
	Open func() (recordlog.Reader, error)
	// Committed, when set, makes a segment's Source.Committed from the
	// segment as opened, its first size bytes.
	Committed func(r io.ReaderAt, size int64) (func() (int64, error), error)
	// Identity is each segment's Source.Identity.
	Identity string
}

// ExportLog writes one segment of a log as Export writes a file: with no
// cursor the first segment not pruned, else the one the cursor names, or the
// next once the cursor stands at the end of a sealed segment that a later
// one follows. A segment is named to a cursor and in the header's source by
// recordlog.LogSegmentKey of the log's id, its number and its first line, so
// a cursor of another log, or of a log made again, names no segment of this
// one and is f.Refusals.CursorOtherFile; one of a pruned segment is
// f.Refusals.CursorExpired. The header names, as pruned_before, the
// segments before the one exported that are gone, and the trailer says the
// end was reached only at the end of the last segment holding a line.
func ExportLog(f Format, src LogSource, q Query, judge Judge, w io.Writer) (Trailer, error) {
	if f.Refusals.CursorExpired == nil || !f.PrunedBefore || src.Open == nil {
		return Trailer{}, fmt.Errorf("%w: an export of a log names pruned_before and refuses an expired cursor", ErrInvalid)
	}
	for range moveRetries {
		seg, after, done, err := openSegment(f.Refusals, src, q.After)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		if err != nil {
			return Trailer{}, err
		}
		tr, err := exportFrom(f, seg, q, after, judge, w)
		return tr, errors.Join(err, done())
	}
	return Trailer{}, fmt.Errorf("%w: %d times running", recordlog.ErrMoved, moveRetries)
}

// exportFrom is Export starting after the cursor after, which may not be the
// query's: past the end of one segment the next starts at its first line,
// and the header still repeats the query asked.
func exportFrom(f Format, src Source, q Query, after string, judge Judge, w io.Writer) (Trailer, error) {
	asked := q.After
	q.After = after
	x, start, end, err := open(f, src, q, judge, w)
	if err != nil {
		return Trailer{}, err
	}
	x.tr.NextCursor = asked
	if after != "" {
		x.tr.NextCursor = after
	}
	if err := x.header(src.Name, src.PrunedBefore); err != nil {
		return Trailer{}, err
	}
	if err := x.scan(start, end); err != nil {
		return Trailer{}, err
	}
	if err := x.tail(end); err != nil {
		return Trailer{}, err
	}
	if src.More {
		x.tr.EndReached = false
	}
	if err := x.trailer(); err != nil {
		return Trailer{}, err
	}
	return x.tr, nil
}

// openSegment finds the segment an export after cursor reads and opens it,
// returning it as a Source, the cursor to start after within it, and what
// closes it.
func openSegment(rf Refusals, src LogSource, cursor string) (Source, string, func() error, error) {
	v, err := src.Open()
	if err != nil {
		return Source{}, "", nil, err
	}
	ans, after := v.First(), cursor
	if cursor != "" {
		if ans, after, err = resume(rf, v, cursor); err != nil {
			return Source{}, "", nil, err
		}
	}
	s := ans.Segment()
	c, err := v.Open(s)
	if err != nil {
		return Source{}, "", nil, err
	}
	m := v.Manifest()
	out := Source{Name: filepath.Join(src.Dir, s.File), R: c, Size: c.Size(), More: holdsLater(v, s),
		PrunedBefore: prunedBefore(m, s.Seq), Identity: src.Identity,
		Key: func(first Digest) Digest { return recordlog.LogSegmentKey(m.LogID, s.Seq, first) }}
	if s.State == recordlog.StateLive {
		path, size := filepath.Join(src.Dir, s.File), c.Size()
		out.Held = func() (bool, error) { return LiveHeld(v, path, size) }
	}
	if src.Committed != nil {
		if out.Committed, err = src.Committed(c, c.Size()); err != nil {
			return Source{}, "", nil, errors.Join(err, c.Close())
		}
	}
	return out, after, c.Close, nil
}

// LiveHeld asks whether a writer holds the log v read, whose live file at
// path was read size bytes long. A log no writer holds now is held all the
// same when that file is no longer size bytes long, or gone: a writer that
// appended or sealed and let go since the read was still writing then.
func LiveHeld(v recordlog.Reader, path string, size int64) (bool, error) {
	held, err := v.Holding().Held()
	if err != nil || held {
		return held, err
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil:
		return false, err
	}
	return info.Size() != size, nil
}

// resume answers for the segment a cursor names, moving past the end of a
// sealed one to the next once that holds a line. A cursor at that end names
// the segment's last line, which the manifest holds, or it is refused as
// changed: the move on reads none of the segment's bytes to check it.
func resume(rf Refusals, v recordlog.Reader, cursor string) (recordlog.SegmentAnswer, string, error) {
	key, offset, line, err := CursorAt(cursor, rf.CursorMalformed)
	if err != nil {
		return recordlog.SegmentAnswer{}, "", err
	}
	ans := v.Locate(key)
	switch ans.State() {
	case recordlog.StatePruned:
		s := ans.Segment()
		return ans, "", fmt.Errorf("%w: segment %d, pruned at %s", rf.CursorExpired, s.Seq, s.PrunedAt.Format(time.RFC3339))
	case recordlog.StateSealed, recordlog.StateLive:
	default:
		return ans, "", fmt.Errorf("%w: %s", rf.CursorOtherFile, ans.Cause())
	}
	s := ans.Segment()
	if s.State != recordlog.StateSealed || offset != s.Bytes {
		return ans, cursor, nil
	}
	if line != s.Last {
		return ans, "", fmt.Errorf("%w: offset %d, the end of segment %d", rf.CursorChanged, offset, s.Seq)
	}
	if holdsLater(v, s) {
		return v.After(s.Seq), "", nil
	}
	return ans, cursor, nil
}

// prunedBefore is how many segments before seq m names gone: those whose
// tombstones were dropped, and those pruned.
func prunedBefore(m recordlog.Manifest, seq int) int {
	n := m.Dropped
	for _, s := range m.Segments {
		if s.Seq < seq && s.State == recordlog.StatePruned {
			n++
		}
	}
	return n
}

// holdsLater reports whether a segment after s held a line, or bytes no
// newline ends, when the log was read, so an export of s has not reached the
// log's end at s's.
func holdsLater(v recordlog.Reader, s recordlog.Segment) bool {
	if s.State != recordlog.StateSealed {
		return false
	}
	next := v.After(s.Seq)
	return next.State() == recordlog.StateSealed ||
		next.State() == recordlog.StateLive && (next.Segment().Lines > 0 || v.Manifest().Tail > 0)
}
