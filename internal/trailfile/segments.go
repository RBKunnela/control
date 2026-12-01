package trailfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/guardana/control/internal/lineexport"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// ErrCursorExpired is a cursor naming a segment that was pruned.
const ErrCursorExpired Error = "trailfile: cursor expired: the segment it names was pruned"

// ErrSegmentFile is a file in a log's directory exported or read on its own: as
// a trail file it would count none of the segments pruned before it.
const ErrSegmentFile Error = "trailfile: the file is a segment of a log; name the log's directory"

// moveRetries bounds how often a read of a log starts again when a seal or a
// prune moved the segment it was opening.
const moveRetries = 3

// IsLog reports whether path names a directory, which only a log of trail
// segments is to a reader of trails: when segmentlog.DirOf names one by it,
// the directory a writer given path opens, or the kernel reaches one by the
// path as spelled. An empty path names none.
func IsLog(path string) (bool, error) {
	dir, err := segmentlog.DirOf(path)
	if err != nil {
		return false, err
	}
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return true, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

// notInLog refuses a file whose directory holds a log's manifest, naming the
// directory command is to be given instead.
func notInLog(path, command string) error {
	dir := filepath.Dir(path)
	_, err := os.Lstat(filepath.Join(dir, segmentlog.ManifestName))
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s; give the log to %s as %s", ErrSegmentFile, strconv.Quote(path), command, strconv.Quote(dir))
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return err
}

// openTrail opens the regular file at path to read as a trail file, without
// waiting on a named pipe. A file whose real directory holds a log's manifest
// is refused for command, judged by the file the descriptor names, so a link
// from outside the log reaches no segment.
func openTrail(path, command string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|readFlags, 0) //nolint:gosec // G304: the path is the operator's to name, and the descriptor is judged before a byte is read
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%w: %s", ErrNotRegular, strconv.Quote(path))
	}
	if err == nil {
		err = inNoLog(path, info, command)
	}
	if err != nil {
		return nil, nil, errors.Join(err, f.Close())
	}
	return f, info, nil
}

// inNoLog refuses the opened file info when the path, its links resolved,
// stands in a log's directory, or names another file than the one opened.
func inNoLog(path string, info fs.FileInfo, command string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	at, err := os.Stat(resolved)
	switch {
	case err != nil:
		return err
	case !os.SameFile(info, at):
		return fmt.Errorf("trailfile: %s named another file once opened", strconv.Quote(path))
	}
	if err := notInLog(path, command); err != nil {
		return err
	}
	return notInLog(resolved, command)
}

// ExportPath exports a trail file as ExportFile does, or one segment of a log
// as ExportLog does when path is a directory.
func ExportPath(path string, q Query, w io.Writer) (Trailer, error) {
	dir, err := IsLog(path)
	switch {
	case err != nil:
		return Trailer{}, err
	case dir:
		return ExportLog(path, q, w)
	}
	return ExportFile(path, q, w)
}

// ExportLog writes the evidence export of the log in dir, one segment at a
// time. With no cursor it is the first segment not pruned. A segment is named
// to a cursor, and in the header's source, by recordlog.SegmentKey of its
// number and its first line, so no two segments of the log share a cursor.
// The trailer says the end was reached only at the end of the last segment
// that held a line when the export began; at the end of an earlier one its
// next_cursor leads into the next. A cursor of a pruned segment is
// ErrCursorExpired, and one no segment the log names has the key of is
// ErrCursorOtherFile. The header's file is the segment's, in dir as
// segmentlog.DirOf names it. A segment opened is read to the end from its
// descriptor, so a seal or a prune while it is read changes nothing read.
func ExportLog(dir string, q Query, w io.Writer) (Trailer, error) {
	if _, err := q.filter(); err != nil {
		return Trailer{}, err
	}
	dir, err := segmentlog.DirOf(dir)
	if err != nil {
		return Trailer{}, err
	}
	for range moveRetries {
		src, after, done, err := openForExport(dir, q.After)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		if err != nil {
			return Trailer{}, err
		}
		tr, err := export(src, q, after, w)
		return tr, errors.Join(err, done())
	}
	return Trailer{}, fmt.Errorf("%w: %d times running", recordlog.ErrMoved, moveRetries)
}

// openForExport finds the segment an export after the cursor reads, and opens
// it. It returns the source, the cursor to start after within it, and what
// closes it.
func openForExport(dir, cursor string) (Source, string, func() error, error) {
	v, err := InspectLog(dir)
	if err != nil {
		return Source{}, "", nil, err
	}
	ans := v.First()
	after := cursor
	if cursor != "" {
		if ans, after, err = resume(v, cursor); err != nil {
			return Source{}, "", nil, err
		}
	}
	return openSource(dir, v, ans.Segment(), after)
}

// resume answers for the segment a cursor names, moving past the end of a
// sealed one to the next once that holds a line. A cursor at that end names
// the segment's last line, which the manifest holds, or it is refused as
// changed: the move on reads none of the segment's bytes to check it.
func resume(v recordlog.Reader, cursor string) (recordlog.SegmentAnswer, string, error) {
	key, offset, line, err := lineexport.CursorAt(cursor, ErrCursorMalformed)
	if err != nil {
		return recordlog.SegmentAnswer{}, "", err
	}
	ans := v.Locate(key)
	switch ans.State() {
	case recordlog.StatePruned:
		s := ans.Segment()
		return ans, "", fmt.Errorf("%w: segment %d, pruned at %s", ErrCursorExpired, s.Seq, s.PrunedAt.Format(time.RFC3339))
	case recordlog.StateSealed, recordlog.StateLive:
	default:
		return ans, "", fmt.Errorf("%w: %s", ErrCursorOtherFile, ans.Cause())
	}
	s := ans.Segment()
	if s.State != recordlog.StateSealed || offset != s.Bytes {
		return ans, cursor, nil
	}
	if line != s.Last {
		return ans, "", fmt.Errorf("%w: offset %d, the end of segment %d", ErrCursorChanged, offset, s.Seq)
	}
	if holdsLater(v, s) {
		return v.After(s.Seq), "", nil
	}
	return ans, cursor, nil
}

// openSource opens the segment s of the log v reads, in dir, as an export's
// source. Whether a writer holds the live segment is asked of the log, and a
// holding of unknown is an error, never free.
func openSource(dir string, v recordlog.Reader, s recordlog.Segment, after string) (Source, string, func() error, error) {
	c, err := v.Open(s)
	if err != nil {
		return Source{}, "", nil, err
	}
	seq := s.Seq
	m := v.Manifest()
	src := Source{Name: filepath.Join(dir, s.File), R: c, Size: c.Size(), More: holdsLater(v, s),
		PrunedBefore: prunedBefore(v, s.Seq), Tenant: m.Tenant, Project: m.Project,
		Key: func(first lineexport.Digest) lineexport.Digest { return recordlog.SegmentKey(seq, first) }}
	if s.State == recordlog.StateLive {
		src.Held = func() (bool, error) { return v.Holding().Held() }
	}
	return src, after, c.Close, nil
}

// prunedBefore is how many segments before seq the view found gone: those
// whose tombstones were dropped, and those pruned.
func prunedBefore(v recordlog.Reader, seq int) int {
	m := v.Manifest()
	n := m.Dropped
	for _, s := range m.Segments {
		if s.Seq < seq && s.State == recordlog.StatePruned {
			n++
		}
	}
	return n
}

// holdsLater reports whether a segment after s held a line, or bytes no
// newline ends, when the view was read, so an export of s has not reached the
// log's end at s's.
func holdsLater(v recordlog.Reader, s recordlog.Segment) bool {
	if s.State != recordlog.StateSealed {
		return false
	}
	next := v.After(s.Seq)
	return next.State() == recordlog.StateSealed ||
		next.State() == recordlog.StateLive && (next.Segment().Lines > 0 || v.Manifest().Tail > 0)
}

// ReadPath reads a trail file as ReadFile does, or every segment of a log not
// pruned, in order, when path is a directory.
func ReadPath(path string, maxLines int) (Report, error) {
	dir, err := IsLog(path)
	switch {
	case err != nil:
		return Report{}, err
	case dir:
		return ReadLog(path, maxLines)
	}
	return ReadFile(path, maxLines)
}

// ReadLog reads every segment of the log in dir that is not pruned, sealed
// ones first and in order, as one file Read reads. A trail whose first events
// were in a pruned segment fails the chain check, which sees only its rest. A
// trail of another tenant or project than the log is bound to, which the log
// refuses at open, refuses the read as ErrDamaged and ErrBinding.
func ReadLog(dir string, maxLines int) (Report, error) {
	for range moveRetries {
		rep, err := readLog(dir, maxLines)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		return rep, err
	}
	return Report{}, fmt.Errorf("%w: %d times running", recordlog.ErrMoved, moveRetries)
}

func readLog(dir string, maxLines int) (Report, error) {
	r, files, done, err := openLog(dir)
	if err != nil {
		return Report{}, err
	}
	defer done()
	rep, err := Read(r, maxLines)
	if err != nil {
		return rep, err
	}
	if err := files.bound.trails(rep.Trails); err != nil {
		return Report{}, err
	}
	rep.Log, rep.Pruned = true, files.pruned
	if rep.Unread == 0 {
		return rep, nil
	}
	if rep.Held, err = files.reader.Holding().Held(); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// logFiles is what openLog found beside the segments it opened: the log as
// read, how many segments are gone, and what the log is bound to.
type logFiles struct {
	reader recordlog.Reader
	pruned int
	bound  binding
}

// openLog opens every segment of the log in dir that is not pruned and
// returns them as one reader, in order, each to the length it had when
// opened, with the live segment's file and the segments gone, and what
// closes them all.
func openLog(dir string) (io.Reader, logFiles, func(), error) {
	v, err := InspectLog(dir)
	if err != nil {
		return nil, logFiles{}, nil, err
	}
	m := v.Manifest()
	var readers []io.Reader
	files := logFiles{reader: v, pruned: prunedBefore(v, m.Live.Seq), bound: binding{tenant: m.Tenant, project: m.Project}}
	var opened []recordlog.Content
	done := func() {
		for _, c := range opened {
			_ = c.Close()
		}
	}
	for _, s := range append(m.Segments, m.Live) {
		if s.State == recordlog.StatePruned {
			continue
		}
		c, err := v.Open(s)
		if err != nil {
			done()
			return nil, logFiles{}, nil, err
		}
		opened = append(opened, c)
		readers = append(readers, io.NewSectionReader(c, 0, c.Size()))
	}
	return io.MultiReader(readers...), files, done, nil
}

// ErrTooLarge is a log whose segments not pruned hold more than a read's
// bound.
const ErrTooLarge Error = "trailfile: the log's segments hold more than the bound"

// LogBytes is every whole line of the segments of the log in dir that are
// not pruned, in order, at most limit bytes of them: a log holding more is
// ErrTooLarge, and one holding an event of another tenant or project than
// it is bound to is ErrDamaged and ErrBinding, as a read of it is.
func LogBytes(dir string, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, fmt.Errorf("%w: %d", ErrLimit, limit)
	}
	for range moveRetries {
		r, files, done, err := openLog(dir)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(r, limit+1))
		done()
		switch {
		case err != nil:
			return nil, err
		case int64(len(raw)) > limit:
			return nil, fmt.Errorf("%w: %d", ErrTooLarge, limit)
		}
		raw = raw[:bytes.LastIndexByte(raw, '\n')+1]
		if err := files.bound.lines(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}
	return nil, fmt.Errorf("%w: %d times running", recordlog.ErrMoved, moveRetries)
}
