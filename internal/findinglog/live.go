package findinglog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/guardana/control/internal/segmentlog"
)

// FileName is the single-file log's name in its directory: a log in that
// form is read and exported, never written.
const FileName = "findings.jsonl"

// MaxLogBytes bounds a single-file log a reader reads, a live segment, and
// by default the segments of a log not pruned.
const MaxLogBytes int64 = 1 << 30

// fileOps are the calls a write and a cut make on the file, so a test can
// make any of them fail.
type fileOps struct {
	write    func(*os.File, []byte) (int, error)
	sync     func(*os.File) error
	truncate func(*os.File, int64) error
}

var osOps = fileOps{write: (*os.File).Write, sync: (*os.File).Sync, truncate: (*os.File).Truncate}

// liveFile is the live segment of a findings log, held under an exclusive
// lock and appended to in whole writes, each closed by its report.
type liveFile struct {
	root *os.Root
	name string
	f    *os.File
	// size is the length of the file up to the end of the last write that
	// was synced.
	size   int64
	failed error
	closed bool
	ops    fileOps
	kind   logKind
	// bound is the binding of the log the file is the live segment of.
	bound binding
}

// openLiveWith opens the file name in root, creating it mode 0600 when
// absent, judges it, locks it and cuts what follows its last report,
// once every whole line was read and judged: what a crash in the middle of
// a write left, none of it reported written. A file a writer of this package
// does not leave is refused as ErrDamaged and left as it is.
func openLiveWith(root *os.Root, name string, k logKind, bound binding, ops fileOps) (*liveFile, error) {
	f, err := openFile(root, name)
	if err != nil {
		return nil, err
	}
	l := &liveFile{root: root, name: name, f: f, ops: ops, kind: k, bound: bound}
	err = l.claim()
	if err == nil {
		err = syncRoot(root)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return l, nil
}

// claim judges the open file, locks it, judges it again, reads and judges
// its lines and cuts what follows the last report. Nothing is cut before
// every whole line was read.
func (l *liveFile) claim() error {
	if _, err := judgedSize(l.f); err != nil {
		return err
	}
	if err := lock(l.f); err != nil {
		return err
	}
	// Another writer may have cut the file or committed a write between the
	// first judgement and the lock; only a length read under it is the log's.
	size, err := judgedSize(l.f)
	if err != nil {
		return err
	}
	if size > MaxLogBytes {
		return fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, size, MaxLogBytes)
	}
	end, err := lastLineEnd(l.kind, l.f, size, false)
	if err == nil {
		err = unreadTail(l.kind, l.f, end, size, &l.bound)
	}
	if err != nil {
		return err
	}
	committed, err := scanBound(l.kind, io.NewSectionReader(l.f, 0, end), false, &l.bound, nil, nil)
	if err != nil {
		return err
	}
	if committed != size {
		if err := errors.Join(l.ops.truncate(l.f, committed), l.f.Sync()); err != nil {
			return fmt.Errorf("cutting what follows the last report: %w", err)
		}
	}
	l.size = committed
	return nil
}

// judgedSize judges the open file as it is now and returns its length.
func judgedSize(f *os.File) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := judgeFile(info); err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// AppendLines writes one whole write, closed by its report, at the end of
// the file and syncs it. A write that fails leaves the file as it was before
// it, and is ErrWrite; when the file cannot be cut back, it is ErrFailed and
// so is every later one. Before the write and after the sync, the file's name
// must still name the file held, at the length it was left; otherwise the
// write is ErrChanged, and so is every later one. ErrFailed and ErrChanged
// match segmentlog.ErrLiveChanged, which fails the log.
func (l *liveFile) AppendLines(ctx context.Context, buf []byte) error {
	if err := l.ready(ctx); err != nil {
		return err
	}
	if err := l.writeSynced(buf); err != nil {
		return liveChanged(l.cutBack(err))
	}
	if err := l.stillHeld(l.size + int64(len(buf))); err != nil {
		return liveChanged(err)
	}
	l.size += int64(len(buf))
	return nil
}

// Check refuses, as an append would, a file no longer as the last write left
// it.
func (l *liveFile) Check() error { return l.ready(context.Background()) }

func (l *liveFile) ready(ctx context.Context) error {
	switch {
	case l.closed:
		return ErrClosed
	case l.failed != nil:
		return liveChanged(l.failed)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return liveChanged(l.stillHeld(l.size))
}

// liveChanged marks a refusal after which the file is not what the log
// counted.
func liveChanged(err error) error {
	if errors.Is(err, ErrChanged) || errors.Is(err, ErrFailed) {
		return fmt.Errorf("%w: %w", segmentlog.ErrLiveChanged, err)
	}
	return err
}

// writeSynced writes buf whole at the end of the file and syncs it.
func (l *liveFile) writeSynced(buf []byte) error {
	n, err := l.ops.write(l.f, buf)
	switch {
	case err != nil:
		return err
	case n != len(buf):
		return io.ErrShortWrite
	}
	return l.ops.sync(l.f)
}

// stillHeld checks that the file's name, not followed, still names the file
// held, that no other name does, and that the file is size bytes long. When
// any fails, what is appended no longer reaches a reader of the name, so the
// file takes nothing more. The file is not cut back: what it holds then is
// not the writer's to judge.
func (l *liveFile) stillHeld(size int64) error {
	held, err := l.f.Stat()
	if err != nil {
		l.failed = fmt.Errorf("%w: %w", ErrChanged, err)
		return l.failed
	}
	named, err := l.root.Lstat(l.name)
	switch {
	case err != nil:
		l.failed = fmt.Errorf("%w: %w", ErrChanged, err)
	case !named.Mode().IsRegular():
		l.failed = fmt.Errorf("%w: %w", ErrChanged, ErrNotRegular)
	case !os.SameFile(held, named):
		l.failed = fmt.Errorf("%w: the name holds another file", ErrChanged)
	case !singleName(held):
		l.failed = fmt.Errorf("%w: %w", ErrChanged, ErrLinks)
	case held.Size() != size:
		l.failed = fmt.Errorf("%w: the file is %d bytes long, and the log left it at %d", ErrChanged, held.Size(), size)
	default:
		return nil
	}
	return l.failed
}

// cutBack returns the file to the length it had before the write that
// failed with cause, and syncs it.
func (l *liveFile) cutBack(cause error) error {
	if err := errors.Join(l.ops.truncate(l.f, l.size), l.f.Sync()); err != nil {
		l.failed = fmt.Errorf("%w: %w", ErrFailed, err)
		return fmt.Errorf("%w: %w; cutting it back failed too: %w", ErrWrite, cause, l.failed)
	}
	return fmt.Errorf("%w: %w", ErrWrite, cause)
}

// Close releases the file and its lock. A second Close does nothing.
func (l *liveFile) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	return l.f.Close()
}
