//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package segmentlog

import "time"

// restoredAt is the clock a test's restore seals the live segment at.
func restoredAt() time.Time { return time.Unix(1_900_000_000, 0) }

func restoreOf(src, dir string) (Manifest, error) { return Restore(src, dir, 1<<10, restoredAt) }

// renameOf renames the checked copy tmp to the target's name, as a restore
// does once the copy passed its check.
func renameOf(t *target, tmp string) error {
	_, err := t.rename(tmp)
	return err
}
