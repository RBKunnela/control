//go:build linux

package files

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// renameNoReplace renames a to b in the directory d with renameat2's
// RENAME_NOREPLACE.
func renameNoReplace(d *os.File, a, b string) error {
	fd := int(d.Fd())
	return noReplaceError(unix.Renameat2(fd, a, fd, b, unix.RENAME_NOREPLACE), a, b)
}

// noReplaceError is the error renameat2 answered for a rename of a to b as
// RenameNoReplaceIn answers it.
func noReplaceError(err error, a, b string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return fmt.Errorf("%w: %q", ErrExists, b)
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EOPNOTSUPP):
		return fmt.Errorf("%w: %w", ErrNoRenameNoReplace, err)
	}
	return &os.LinkError{Op: "renameat2", Old: a, New: b, Err: err}
}
