package files

import (
	"errors"
	"io/fs"
	"os"
)

// CreateNoReplace is CreateNoReplaceIn through a handle to dir, which the
// tests take a directory's name for.
func CreateNoReplace(dir, name string, body []byte, perm fs.FileMode) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	return errors.Join(CreateNoReplaceIn(root, name, body, perm), root.Close())
}

// BetweenExchanges sets what runs once ReplaceJudgedIn's new file took the
// name, for the test's length.
func BetweenExchanges(t interface{ Cleanup(func()) }, f func(root *os.Root, tmp string)) {
	saved := betweenExchanges
	betweenExchanges = f
	t.Cleanup(func() { betweenExchanges = saved })
}

// BeforeLocked sets what runs once ReplaceJudgedIn opened a file under name,
// the judged file or the new one, and before it waits for that file's lock,
// for the test's length.
func BeforeLocked(t interface{ Cleanup(func()) }, f func(name string)) {
	saved := beforeLocked
	beforeLocked = f
	t.Cleanup(func() { beforeLocked = saved })
}

// CloseRenamed sets what closes the directory RenameNoReplaceIn renamed in,
// for the test's length.
func CloseRenamed(t interface{ Cleanup(func()) }, f func(*os.File) error) {
	saved := closeRenamed
	closeRenamed = f
	t.Cleanup(func() { closeRenamed = saved })
}

// InSettle sets what runs once ReplaceJudgedIn's settle removed the judged
// file and before it judges what the name holds, for the test's length.
func InSettle(t interface{ Cleanup(func()) }, f func()) {
	saved := inSettle
	inSettle = f
	t.Cleanup(func() { inSettle = saved })
}

// AfterUnswappableWalk sets what runs between ReadUnswappable's walk and its
// open of the directory the walk reached, until the test ends.
func AfterUnswappableWalk(t interface{ Cleanup(func()) }, f func(dir string)) {
	afterUnswappableWalk = f
	t.Cleanup(func() { afterUnswappableWalk = func(string) {} })
}

// BeforeUnswappableOpen sets what runs between ReadUnswappable's Lstat of the
// name and its open, for the test's length.
func BeforeUnswappableOpen(t interface{ Cleanup(func()) }, f func(root *os.Root, name string)) {
	saved := beforeUnswappableOpen
	beforeUnswappableOpen = f
	t.Cleanup(func() { beforeUnswappableOpen = saved })
}
