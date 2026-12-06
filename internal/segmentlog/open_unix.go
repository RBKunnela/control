//go:build unix

package segmentlog

import (
	"io/fs"
	"syscall"
)

// openFlags keep an open from following a link at a name and from waiting on
// a named pipe before its type is judged.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// singleName reports whether info's file has exactly one name.
func singleName(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st != nil && st.Nlink == 1
}
