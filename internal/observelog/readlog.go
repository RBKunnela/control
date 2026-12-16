package observelog

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// moveRetries bounds how often a read of a log starts again when a seal or a
// prune moved a segment it was opening.
const moveRetries = 3

// ReadDir reads the observation log in dir, of either form: the single-file
// log as ReadCommitted reads it, or a log of segments as ReadLog does. A
// directory holding both, or a segment and no manifest, beside the single
// file or not, is ErrDamaged, and one holding neither is ErrNoLog, which
// matches fs.ErrNotExist too. dir is judged and read as readDir names it.
func ReadDir(dir string) (Committed, error) {
	dir, err := readDir(dir)
	if err != nil {
		return Committed{}, err
	}
	single, segments, err := forms(dir)
	switch {
	case err != nil:
		return Committed{}, err
	case single:
		if err := noOrphan(dir); err != nil {
			return Committed{}, err
		}
		return ReadCommitted(filepath.Join(dir, FileName))
	case segments:
		return ReadLog(dir)
	}
	return Committed{}, noLog(dir)
}

// readDir is dir as segmentlog.DirOf names it, the one directory a reader
// judges, reads and reports, as a writer given dir names it. A dir that does
// not exist holds no log, and an empty one names none, as to a writer.
func readDir(dir string) (string, error) {
	named, err := segmentlog.DirOf(dir)
	if err != nil {
		return "", err
	}
	_, err = os.Stat(named)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("%w: %s: %w", ErrNoLog, strconv.Quote(named), fs.ErrNotExist)
	case err != nil:
		return "", err
	}
	return named, nil
}

// noLog refuses dir, which holds neither the single-file log nor a
// manifest: as ErrDamaged when it holds a segment no manifest names, and
// otherwise as ErrNoLog.
func noLog(dir string) error {
	if err := noOrphan(dir); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s: %w", ErrNoLog, strconv.Quote(dir), fs.ErrNotExist)
}

// noOrphan refuses dir, which holds no manifest, as ErrDamaged when it holds
// a segment: a log of segments that lost its manifest, which the single file
// beside it does not stand for.
func noOrphan(dir string) error {
	orphans, err := segmentlog.HoldsSegment(dir)
	switch {
	case err != nil:
		return err
	case orphans:
		return fmt.Errorf("%w: %s holds segments and no manifest names them", ErrDamaged, strconv.Quote(dir))
	}
	return nil
}

// forms reports whether dir holds the single-file log and whether it holds
// a log of segments' manifest; a directory holding both is ErrDamaged.
func forms(dir string) (single, segments bool, err error) {
	if single, err = present(filepath.Join(dir, FileName)); err != nil {
		return false, false, err
	}
	if segments, err = present(filepath.Join(dir, segmentlog.ManifestName)); err != nil {
		return false, false, err
	}
	if single && segments {
		return false, false, fmt.Errorf("%w: %s holds the single-file log and a log of segments", ErrDamaged, strconv.Quote(dir))
	}
	return single, segments, nil
}

func present(path string) (bool, error) {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// ReadLog returns, in order, the records of the log of segments in dir that
// an import report closes, from every segment not pruned, as the log stood
// when read. It takes no lock and writes nothing. The segments are read as
// one run of lines, so a write whose report is in a later segment than its
// first line is one write. A line no writer of this package leaves, a record
// of another tenant or project than the log is bound to, and a write that
// begins in a sealed segment with no report after it are ErrDamaged. What
// follows the last report, all of it in the live segment, is a write still
// open, left out and reported as Unclosed; the segments gone are counted as
// Pruned.
func ReadLog(dir string) (Committed, error) {
	for range moveRetries {
		c, err := readLog(dir)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		return c, err
	}
	return Committed{}, fmt.Errorf("%w: %d times running", recordlog.ErrMoved, moveRetries)
}

func readLog(dir string) (Committed, error) {
	v, err := segmentlog.Inspect(recordConfig(dir))
	if err != nil {
		return Committed{}, err
	}
	m := v.Manifest()
	r, total, done, err := openSegments(v, m)
	if err != nil {
		return Committed{}, err
	}
	defer done()
	var out []*observev1.Record
	bound := binding{tenant: m.Tenant, project: m.Project}
	var newer int
	_, committed, err := scanBound(r, &bound, func(write []*observev1.Record) { out = append(out, write...) }, &newer)
	var fault *lineFault
	switch {
	case errors.As(err, &fault) && errors.Is(fault.cause, bufio.ErrBufferFull):
		return Committed{}, fmt.Errorf("%w: line %d is over %d bytes", ErrDamaged, fault.number, observe.MaxLineBytes)
	case errors.As(err, &fault):
		return Committed{}, fmt.Errorf("%w: line %d", ErrDamaged, fault.number)
	case err != nil:
		return Committed{}, err
	}
	for i, rec := range out {
		if bound.refuses(rec) {
			return Committed{}, fmt.Errorf("%w: %w: record %d", ErrDamaged, ErrBinding, i+1)
		}
	}
	if committed < total-m.Live.Bytes {
		return Committed{}, fmt.Errorf("%w: a sealed segment ends in a write no import report closes", ErrDamaged)
	}
	_, pruned := m.Counts()
	return Committed{Records: out, Unclosed: committed < total || m.Tail > 0, Pruned: m.Dropped + pruned, Newer: newer}, nil
}

// shorter refuses a segment that opened shorter than the log was read with:
// a live one a writer's open cut since, by what followed its last report, is
// read again as moved; a sealed one is damage.
func shorter(s recordlog.Segment) error {
	if s.State == recordlog.StateLive {
		return fmt.Errorf("%w: the live segment is shorter than when the log was read", recordlog.ErrMoved)
	}
	return fmt.Errorf("%w: segment %d is shorter than the log names it", ErrDamaged, s.Seq)
}

// openSegments opens every segment of v that is not pruned and returns their
// whole lines as one reader, in order, each to the length it had when
// opened, with their length and what closes them.
func openSegments(v recordlog.Reader, m recordlog.Manifest) (io.Reader, int64, func(), error) {
	var readers []io.Reader
	var opened []recordlog.Content
	var total int64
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
			return nil, 0, nil, err
		}
		opened = append(opened, c)
		size := s.Bytes
		if size > c.Size() {
			done()
			return nil, 0, nil, shorter(s)
		}
		readers = append(readers, io.NewSectionReader(c, 0, size))
		total += size
	}
	return io.MultiReader(readers...), total, done, nil
}
