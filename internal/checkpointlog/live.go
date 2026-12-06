package checkpointlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/segmentlog"
)

// The refusals of the live segment's file.
var (
	// ErrFile is a live file that is not a regular file of this account,
	// with one name, that the group and others cannot reach.
	ErrFile = errors.New("checkpointlog: the live segment is not a private regular file of this account with one name")
	// ErrDamaged is a live file whose bytes after its last line end are not
	// what a crash in the middle of an append leaves.
	ErrDamaged = errors.New("checkpointlog: the live segment is damaged")
	// ErrChanged is a live file no longer as the last append left it, or one
	// a failed append could not be cut back from; it refuses every later
	// append.
	ErrChanged = errors.New("checkpointlog: the live segment changed under the log")
	// ErrWrite is an append that failed and left the file as it was.
	ErrWrite = errors.New("checkpointlog: the append failed")
	// ErrClosed is a call on a file or a log that was closed.
	ErrClosed = errors.New("checkpointlog: closed")
)

// liveFile is the live segment, held under the writer's lock and appended to
// in whole synced writes.
type liveFile struct {
	root   *os.Root
	name   string
	f      *os.File
	size   int64
	failed error
	closed bool
}

// openLive opens the live segment name in root, creating it mode 0600 when
// absent, locks it and cuts what a crash left after its last line end.
func openLive(root *os.Root, name string) (segmentlog.LiveFile, error) {
	f, err := openFile(root, name)
	if err != nil {
		return nil, err
	}
	l := &liveFile{root: root, name: name, f: f}
	err = l.claim()
	if err == nil {
		err = syncRoot(root)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return l, nil
}

// claim locks the judged file and cuts its torn tail, judging it again under
// the lock, since another writer may have changed it before.
func (l *liveFile) claim() error {
	if _, err := judgedSize(l.f); err != nil {
		return err
	}
	if err := segmentlog.Lock(l.f); err != nil {
		return err
	}
	size, err := judgedSize(l.f)
	if err != nil {
		return err
	}
	end, err := lastLineEnd(l.f, size)
	if err != nil {
		return err
	}
	if end != size {
		if err := errors.Join(l.f.Truncate(end), l.f.Sync()); err != nil {
			return fmt.Errorf("cutting a torn last line: %w", err)
		}
	}
	l.size = end
	return nil
}

// lastLineEnd is the length of the file up to its last line end. A writer
// leaves at most one line after it, so more than evidence.MaxLineBytes
// there, or a tail that cannot start an envelope, is ErrDamaged.
func lastLineEnd(f *os.File, size int64) (int64, error) {
	if size == 0 {
		return 0, nil
	}
	window := min(size, int64(evidence.MaxLineBytes)+1)
	tail := make([]byte, window)
	if _, err := f.ReadAt(tail, size-window); err != nil {
		return 0, err
	}
	start := bytes.LastIndexByte(tail, '\n') + 1
	switch {
	case start == 0 && size > int64(evidence.MaxLineBytes):
		return 0, fmt.Errorf("%w: more than %d bytes follow the last line end", ErrDamaged, evidence.MaxLineBytes)
	case start < len(tail) && tail[start] != '{':
		return 0, fmt.Errorf("%w: the bytes after the last line end do not start an envelope", ErrDamaged)
	}
	return size - window + int64(start), nil
}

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

func judgeFile(info fs.FileInfo) error {
	switch {
	case !info.Mode().IsRegular():
		return fmt.Errorf("%w: %s", ErrFile, info.Mode().Type())
	case info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%w: mode %04o", ErrFile, info.Mode().Perm())
	case !singleName(info):
		return fmt.Errorf("%w: it has another name", ErrFile)
	}
	if err := files.CheckOwnedBy(info, os.Geteuid()); err != nil {
		return fmt.Errorf("%w: %w", ErrFile, err)
	}
	return nil
}

// openFile opens name in root to append to it, creating it when nothing is
// there. A root follows a link that stays inside it, so a link is refused by
// its entry before the open, and the descriptor must be the file it named.
func openFile(root *os.Root, name string) (*os.File, error) {
	flag := os.O_RDWR | os.O_APPEND | openFlags
	before, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		before, flag = nil, flag|os.O_CREATE|os.O_EXCL
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s", ErrFile, before.Mode().Type())
	}
	f, err := root.OpenFile(name, flag, 0o600)
	if err != nil {
		return nil, err
	}
	if before != nil {
		after, err := f.Stat()
		if err == nil && !os.SameFile(before, after) {
			err = fmt.Errorf("%w: another file stood at the name when it was opened", ErrChanged)
		}
		if err != nil {
			return nil, errors.Join(err, f.Close())
		}
	}
	return f, nil
}

func syncRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// AppendLines writes lines whole at the end of the file and syncs them. A
// failed write is cut back; a file that cannot be, or whose name no longer
// names it at the length the log left, refuses this and every later append
// with an error matching segmentlog.ErrLiveChanged.
func (l *liveFile) AppendLines(ctx context.Context, lines []byte) error {
	if err := l.ready(ctx); err != nil {
		return err
	}
	if err := l.write(lines); err != nil {
		if cut := errors.Join(l.f.Truncate(l.size), l.f.Sync()); cut != nil {
			l.failed = fmt.Errorf("%w: cutting a failed append back: %w", ErrChanged, cut)
			return fmt.Errorf("%w: %w", segmentlog.ErrLiveChanged, l.failed)
		}
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	if err := l.stillHeld(l.size + int64(len(lines))); err != nil {
		return fmt.Errorf("%w: %w", segmentlog.ErrLiveChanged, err)
	}
	l.size += int64(len(lines))
	return nil
}

func (l *liveFile) write(lines []byte) error {
	n, err := l.f.Write(lines)
	switch {
	case err != nil:
		return err
	case n != len(lines):
		return io.ErrShortWrite
	}
	return l.f.Sync()
}

// Check refuses, as an append would, a file no longer as the last append
// left it.
func (l *liveFile) Check() error { return l.ready(context.Background()) }

func (l *liveFile) ready(ctx context.Context) error {
	switch {
	case l.closed:
		return ErrClosed
	case l.failed != nil:
		return fmt.Errorf("%w: %w", segmentlog.ErrLiveChanged, l.failed)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := l.stillHeld(l.size); err != nil {
		return fmt.Errorf("%w: %w", segmentlog.ErrLiveChanged, err)
	}
	return nil
}

// stillHeld checks that the file's name, not followed, names the file held,
// with no other name, at size bytes; otherwise the file takes nothing more.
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
	case !os.SameFile(held, named) || !named.Mode().IsRegular():
		l.failed = fmt.Errorf("%w: the name holds another file", ErrChanged)
	case !singleName(held):
		l.failed = fmt.Errorf("%w: the file has another name", ErrChanged)
	case held.Size() != size:
		l.failed = fmt.Errorf("%w: the file is %d bytes long, and the log left it at %d", ErrChanged, held.Size(), size)
	default:
		return nil
	}
	return l.failed
}

// Close releases the file and its lock. A second Close does nothing.
func (l *liveFile) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	return l.f.Close()
}
