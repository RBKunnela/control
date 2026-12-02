package files

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestNoReplaceErrorMapsEachDarwinErrno: renameatx_np's EEXIST answers ErrExists;
// EINVAL and ENOTSUP answer ErrNoRenameNoReplace; any other errno passes through.
func TestNoReplaceErrorMapsEachDarwinErrno(t *testing.T) {
	checkNoReplaceErrors(t, "renameatx_np", unix.EINVAL, unix.ENOTSUP)
}
