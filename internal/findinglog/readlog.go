package findinglog

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/lineexport"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// moveRetries bounds how often a read of a log starts again when a seal or a
// prune moved a segment it was opening.
const moveRetries = 3

// Committed is what a read of a findings log found.
type Committed struct {
	// Records are those of every write a report closes, in log order, after
	// the header a single-file log may start with.
	Records []*findingv1alpha1.Record
	// Lines are the lines the log holds for Records, one each, newline
	// included.
	Lines [][]byte
	// Tail is what the log held past its last committed write.
	Tail Tail
	// LogID names a log of segments; a single-file log has none.
	LogID string
	// Pruned is how many segments of a log of segments are gone, pruned or
	// their tombstones dropped, so Records are not the whole log; a
	// single-file log has none.
	Pruned int
	// Through is the number of the last segment before the live one: each
	// segment up to it is sealed, its records in Records, or gone and counted
	// in Pruned. A single-file log has none.
	Through int
	// Kind is KindFindings or KindDetectorFindings, as the log's manifest
	// names it; a single-file log is of KindFindings.
	Kind string
}

func (c *Committed) keep(write []*findingv1alpha1.Record, lines [][]byte) {
	c.Records = append(c.Records, write...)
	c.Lines = append(c.Lines, lines...)
}

// ReadDir reads the findings log supervision writes in dir, of either form:
// the single-file log as ReadFileTail reads it, or a log of segments as
// ReadLog does. A directory holding both, or a segment and no manifest,
// beside the single file or not, is ErrDamaged, and one holding neither is
// ErrNoLog, which matches fs.ErrNotExist too. A detector findings log is
// recordlog.ErrLogKind. dir is judged and read as readDir names it.
func ReadDir(dir string) (Committed, error) { return readDirOf(dir, false) }

// ReadAnyDir is ReadDir that reads a detector findings log too, as
// ReadDetectorLog does.
func ReadAnyDir(dir string) (Committed, error) { return readDirOf(dir, true) }

func readDirOf(dir string, either bool) (Committed, error) {
	dir, err := readDir(dir)
	if err != nil {
		return Committed{}, err
	}
	single, err := present(filepath.Join(dir, FileName))
	if err != nil {
		return Committed{}, err
	}
	segments, err := present(filepath.Join(dir, segmentlog.ManifestName))
	switch {
	case err != nil:
		return Committed{}, err
	case single && segments:
		return Committed{}, fmt.Errorf("%w: %s holds the single-file log and a log of segments", ErrDamaged, strconv.Quote(dir))
	case single:
		if err := noOrphan(dir); err != nil {
			return Committed{}, err
		}
		return readFileTail(filepath.Join(dir, FileName))
	case segments && either:
		k, err := kindOfLog(dir)
		if err != nil {
			return Committed{}, err
		}
		return readSegments(k, dir)
	case segments:
		return readSegments(kindFindings, dir)
	}
	return Committed{}, noLog(dir)
}

// kindOfLog is the kind of findings log the manifest in dir names. Each
// read after opens the log again for that kind alone, so a log replaced in
// between by one of another kind is refused there.
func kindOfLog(dir string) (logKind, error) {
	v, err := segmentlog.Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: dir, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: MaxLineBytes}})
	if err != nil {
		return 0, err
	}
	name := v.Manifest().LogKind
	k, ok := kindOfManifest(name)
	if !ok {
		return 0, fmt.Errorf("%w: a reader of a log of %q or %q reads a log of %s", recordlog.ErrLogKind, KindFindings, KindDetectorFindings, strconv.Quote(name))
	}
	return k, nil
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
// a report closes, from every segment not pruned, with their lines, as the
// log stood when read. It takes no lock and writes nothing. The segments are
// read as one run of lines, so a write whose report is in a later segment
// than its first finding is one write. A line no writer of this package
// leaves, a header, a record of another tenant or project than the log is
// bound to, and a write that begins in a sealed segment with no report after
// it are ErrDamaged. What follows the last report, all of it in the live
// segment, is a write still open, left out and counted in Tail; the segments
// gone are counted as Pruned. dir is read, and asked whether a writer holds
// its live segment, as readDir names it.
func ReadLog(dir string) (Committed, error) {
	dir, err := readDir(dir)
	if err != nil {
		return Committed{}, err
	}
	return readSegments(kindFindings, dir)
}

// ReadDetectorLog is ReadLog of a detector findings log, whose writes each
// an import report closes; a log supervision writes is recordlog.ErrLogKind.
func ReadDetectorLog(dir string) (Committed, error) {
	dir, err := readDir(dir)
	if err != nil {
		return Committed{}, err
	}
	return readSegments(kindDetector, dir)
}

// readSegments is ReadLog of the log of kind k in dir, named as readDir
// names it.
func readSegments(k logKind, dir string) (Committed, error) {
	for range moveRetries {
		c, err := readLog(k, dir)
		if errors.Is(err, recordlog.ErrMoved) {
			continue
		}
		return c, err
	}
	return Committed{}, fmt.Errorf("%w: %d times running", recordlog.ErrMoved, moveRetries)
}

// inspectLog reads the log a read reads; a test changes the log between the
// read and the question whether a writer holds it.
var inspectLog = segmentlog.Inspect

func readLog(k logKind, dir string) (Committed, error) {
	v, err := inspectLog(recordConfigOf(k, dir))
	if err != nil {
		return Committed{}, err
	}
	m := v.Manifest()
	r, total, done, err := openSegments(v, m)
	if err != nil {
		return Committed{}, err
	}
	defer done()
	c := Committed{Kind: k.manifestName()}
	committed, err := scanLog(k, r, false, c.keep)
	if err != nil {
		return Committed{}, err
	}
	bound := binding{tenant: m.Tenant, project: m.Project}
	for i, rec := range c.Records {
		if bound.refuses(rec) {
			return Committed{}, fmt.Errorf("%w: %w: record %d", ErrDamaged, ErrBinding, i+1)
		}
	}
	if committed < total-m.Live.Bytes {
		return Committed{}, fmt.Errorf("%w: a sealed segment ends in a write no report closes", ErrDamaged)
	}
	_, pruned := m.Counts()
	c.LogID, c.Pruned, c.Through = m.LogID, m.Dropped+pruned, m.Dropped+len(m.Segments)
	if tail := total - committed + m.Tail; tail > 0 {
		held, err := lineexport.LiveHeld(v, filepath.Join(dir, segmentlog.LiveName), m.Live.Bytes+m.Tail)
		if err != nil {
			return Committed{}, err
		}
		c.Tail = Tail{Bytes: tail, Held: held}
	}
	return c, nil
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
		if s.Bytes > c.Size() {
			done()
			return nil, 0, nil, shorter(s)
		}
		readers = append(readers, io.NewSectionReader(c, 0, s.Bytes))
		total += s.Bytes
	}
	return io.MultiReader(readers...), total, done, nil
}
