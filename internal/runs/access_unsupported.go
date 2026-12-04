//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package runs

// mayWrite answers what the lock answers here: neither handle opens a
// directory on a platform with no file lock.
func mayWrite(string) error { return ErrNoLock }
