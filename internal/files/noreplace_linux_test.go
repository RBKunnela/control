package files

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestNoReplaceErrorMapsEachLinuxErrno: renameat2's EEXIST answers ErrExists;
// EINVAL, ENOSYS and EOPNOTSUPP answer ErrNoRenameNoReplace; any other errno passes through.
func TestNoReplaceErrorMapsEachLinuxErrno(t *testing.T) {
	checkNoReplaceErrors(t, "renameat2", unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP)
}
