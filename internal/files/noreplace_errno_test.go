//go:build linux || darwin

package files

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// checkNoReplaceErrors checks noReplaceError for the rename op: a taken name
// answers ErrExists naming it; each errno of unsupported answers
// ErrNoRenameNoReplace with that errno; any other errno passes through.
func checkNoReplaceErrors(t *testing.T, op string, unsupported ...unix.Errno) {
	t.Helper()
	if err := noReplaceError(nil, "from", "to"); err != nil {
		t.Errorf("no errno: %v, want nil", err)
	}
	if err := noReplaceError(unix.EEXIST, "from", "to"); sentinelOf(err) != "ErrExists" ||
		err.Error() != `files: the name exists already: "to"` {
		t.Errorf("EEXIST: %v, want ErrExists naming \"to\"", err)
	}
	for _, errno := range unsupported {
		if err := noReplaceError(errno, "from", "to"); sentinelOf(err) != "ErrNoRenameNoReplace" || !errors.Is(err, errno) {
			t.Errorf("%v: %v, want ErrNoRenameNoReplace with the errno", errno, err)
		}
	}
	checkPassedThrough(t, op, noReplaceError(unix.EACCES, "from", "to"))
}

// checkPassedThrough checks that err is op's own error for EACCES, a rename
// of from to to, and neither sentinel.
func checkPassedThrough(t *testing.T, op string, err error) {
	t.Helper()
	var link *os.LinkError
	if sentinelOf(err) != "" || !errors.As(err, &link) || link.Op != op || link.Old != "from" || link.New != "to" ||
		!errors.Is(err, unix.EACCES) {
		t.Errorf("EACCES: %v, want the %s error passed through", err, op)
	}
}

// sentinelOf names the sentinel err is, empty for neither.
func sentinelOf(err error) string {
	switch {
	case errors.Is(err, ErrExists) && errors.Is(err, ErrNoRenameNoReplace):
		return "both"
	case errors.Is(err, ErrExists):
		return "ErrExists"
	case errors.Is(err, ErrNoRenameNoReplace):
		return "ErrNoRenameNoReplace"
	}
	return ""
}
