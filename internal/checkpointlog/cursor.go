package checkpointlog

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CursorFile is the file in the plane's spool directory that keeps the
// position after the last checkpoint its collector took.
const CursorFile = "checkpoints.cursor"

// CursorTemp is the file in the same directory a position is written to
// before it is renamed over CursorFile.
const CursorTemp = CursorFile + ".tmp"

// maxCursorBytes bounds the cursor's file: a log id and a position.
const maxCursorBytes = 128

// ErrCursor is a cursor that could not be read or written.
var ErrCursor = errors.New("checkpointlog: the checkpoint cursor")

// Cursor is where a plane's checkpoint exporter stands in its log, kept in
// CursorFile as the log id and the position, so a position of a log made
// again is not taken for one of this log. A lost or damaged cursor costs
// checkpoints sent again, which a collector holds already and skips.
type Cursor struct {
	dir, path, logID string
}

// NewCursor is the cursor of the log named logID beside the spool in dir.
func NewCursor(dir, logID string) Cursor {
	return Cursor{dir: dir, path: filepath.Join(dir, CursorFile), logID: logID}
}

// Load reads the position stored: 0 when none is or it is of another log,
// and 0 with ErrCursor when the file is not one cursor line.
func (c Cursor) Load() (uint64, error) {
	raw, err := c.read()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("%w: %w", ErrCursor, err)
	}
	id, digits, ok := strings.Cut(strings.TrimSuffix(string(raw), "\n"), " ")
	at, perr := strconv.ParseUint(digits, 10, 64)
	if !ok || perr != nil || string(cursorLine(id, at)) != string(raw) {
		return 0, fmt.Errorf("%w: %s is not one line of a log id and a position", ErrCursor, c.path)
	}
	if id != c.logID {
		return 0, nil
	}
	return at, nil
}

func (c Cursor) read() ([]byte, error) {
	f, err := os.OpenFile(c.path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := oneRegularName(info); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCursorBytes+1))
	if err == nil && len(raw) > maxCursorBytes {
		err = fmt.Errorf("over %d bytes", maxCursorBytes)
	}
	return raw, err
}

// Store writes position at durably to CursorTemp, then renames it over
// CursorFile, so a crash leaves the last position or this one. A cursor file
// that is not a regular file of one name is refused.
func (c Cursor) Store(at uint64) error {
	if err := c.write(cursorLine(c.logID, at)); err != nil {
		return fmt.Errorf("%w: %w", ErrCursor, err)
	}
	return nil
}

func (c Cursor) write(line []byte) error {
	root, err := os.OpenRoot(c.dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(CursorFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := oneRegularName(info); err != nil {
			return err
		}
	}
	// A temporary file a crash left is unlinked, never opened, so a second
	// name it may have keeps its bytes.
	if err := root.Remove(CursorTemp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(CursorTemp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openFlags, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, root.Remove(CursorTemp))
	}
	if err := root.Rename(CursorTemp, CursorFile); err != nil {
		return errors.Join(err, root.Remove(CursorTemp))
	}
	return syncRoot(root)
}

// oneRegularName refuses a file that is not a regular file of one name: a
// second name would let a write meant for the cursor reach another file.
func oneRegularName(info fs.FileInfo) error {
	switch {
	case !info.Mode().IsRegular():
		return errors.New("not a regular file")
	case !singleName(info):
		return errors.New("not a file of one name")
	}
	return nil
}

func cursorLine(logID string, at uint64) []byte {
	return []byte(logID + " " + strconv.FormatUint(at, 10) + "\n")
}
