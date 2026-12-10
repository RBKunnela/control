package findinglog

import (
	"fmt"
	"io"
	"os"
	"strconv"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/files"
)

// ReadFile returns, in file order, the log's header when it has one, then
// the records of the log file at path that a report closes. It takes no
// lock, writes nothing and creates nothing, so it reads a log a writer holds
// as the file stood when opened.
//
// The file must pass the writer's own judgement: a regular file of this
// account that the group and others cannot reach, with no other name and no
// longer than MaxLogBytes; a link at path is refused as ErrNotRegular. The
// bytes after the last newline are a line still being written and are left
// out, as are the findings after the last report. A file the writer does not
// leave is ErrDamaged, naming the line and its byte offset but none of its
// bytes. A missing file is an error that matches fs.ErrNotExist.
func ReadFile(path string) ([]*findingv1alpha1.Record, error) {
	if !files.PermissionBits {
		return nil, ErrNoPermissionBits
	}
	named, err := os.Lstat(path)
	switch {
	case err != nil:
		return nil, err
	case !named.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, strconv.Quote(path))
	}
	// A link put at the name after the Lstat is not followed, and a named
	// pipe is not waited on.
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0) //nolint:gosec // G304: the path is the operator's to name, and the descriptor is judged before a byte is read
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := judgeFile(info); err != nil {
		return nil, err
	}
	if info.Size() > MaxLogBytes {
		return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, info.Size(), MaxLogBytes)
	}
	c, _, err := readCommitted(f, info.Size())
	return c.Records, err
}

// Tail is what a log held past its last committed write when it was read.
type Tail struct {
	// Bytes counts the lines no report closes and the bytes after the last
	// newline.
	Bytes int64
	// Held says a writer held the log then, or the file's size changed
	// while it was read, so the tail is a write still open; it is asked only
	// when Bytes is not zero.
	Held bool
}

// ReadFileTail is ReadFile, judging the file as it does, that also returns
// the log's tail: a writer that holds the log is still writing it, and
// without one the tail is a write no report will close.
func ReadFileTail(path string) ([]*findingv1alpha1.Record, Tail, error) {
	c, err := readFileTail(path)
	return c.Records, c.Tail, err
}

func readFileTail(path string) (Committed, error) {
	f, size, err := openToRead(path)
	if err != nil {
		return Committed{}, err
	}
	defer func() { _ = f.Close() }()
	c, committed, err := readCommitted(f, size)
	if err != nil || committed == size {
		return c, err
	}
	held, err := heldByWriter(f)
	if err != nil {
		return Committed{}, err
	}
	if !held {
		// A writer that committed and let go after the size was taken has
		// changed the size: that tail was a write in progress.
		now, err := f.Stat()
		if err != nil {
			return Committed{}, err
		}
		held = now.Size() != size
	}
	c.Tail = Tail{Bytes: size - committed, Held: held}
	return c, nil
}

// readCommitted reads the first size bytes of the single-file log r as a
// writer judged them and returns the header and the records of every write
// a report closes, with their lines, and where the last of those writes
// ends.
func readCommitted(r io.ReaderAt, size int64) (Committed, int64, error) {
	end, err := lastLineEnd(kindFindings, r, size, true)
	if err != nil {
		return Committed{}, 0, err
	}
	c := Committed{Kind: KindFindings}
	committed, err := scanLog(kindFindings, io.NewSectionReader(r, 0, end), true, c.keep)
	if err != nil {
		return Committed{}, 0, err
	}
	return c, committed, nil
}
