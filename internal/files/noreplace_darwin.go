//go:build darwin

package files

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// renameNoReplace renames a to b in the directory d with renameatx_np's
// RENAME_EXCL.
func renameNoReplace(d *os.File, a, b string) error {
	fd := int(d.Fd())
	return noReplaceError(unix.RenameatxNp(fd, a, fd, b, unix.RENAME_EXCL), a, b)
}

// noReplaceError is the error renameatx_np answered for a rename of a to b as
// RenameNoReplaceIn answers it.
func noReplaceError(err error, a, b string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return fmt.Errorf("%w: %q", ErrExists, b)
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOTSUP):
		return fmt.Errorf("%w: %w", ErrNoRenameNoReplace, err)
	}
	return &os.LinkError{Op: "renameatx_np", Old: a, New: b, Err: err}
}
