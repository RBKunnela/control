package observelog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/guardana/control/internal/files"
)

// forbidden is the permission bits neither the directory nor the log file may
// have: the log is testimony about one account's agents, for that account
// alone to read or write.
const forbidden fs.FileMode = 0o077

// ownerWanted is the account info has to belong to: this process's, for the
// directory and for the log file alike.
var ownerWanted = func(fs.FileInfo) int { return os.Geteuid() }

// openFile opens the file name in root to append to it, creating it when
// nothing is there. A root follows a symbolic link that stays inside the
// directory whatever the open's flags say, so a link is refused by its
// directory entry before the open, and the descriptor has to be the file that
// entry named.
func openFile(root *os.Root, name string) (*os.File, error) {
	flag := os.O_RDWR | os.O_APPEND | writeFlags
	before, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		before, flag = nil, flag|os.O_CREATE|os.O_EXCL
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, before.Mode().Type())
	}
	f, err := root.OpenFile(name, flag, 0o600)
	if err != nil {
		return nil, err
	}
	if before != nil {
		after, err := f.Stat()
		if err == nil && !os.SameFile(before, after) {
			err = fmt.Errorf("%w: another file stood at the name when it was opened", ErrChanged)
		}
		if err != nil {
			return nil, errors.Join(err, f.Close())
		}
	}
	return f, nil
}

// judgeFile refuses an opened log file that is not a regular file of this
// account that the group and others cannot reach, with no name but the log's.
// The directory is this account's alone, so only this account could have
// made a second name, but a write the log's checks of its own name cannot
// see would reach a reader of the other.
func judgeFile(info fs.FileInfo) error {
	switch {
	case !info.Mode().IsRegular():
		return ErrNotRegular
	case info.Mode().Perm()&forbidden != 0:
		return fmt.Errorf("%w: mode %04o", ErrFileMode, info.Mode().Perm())
	case !singleName(info):
		return ErrLinks
	}
	return checkOwner(info)
}

// checkOwner refuses a file or directory this account does not own, and one
// whose owner the platform does not name.
func checkOwner(info fs.FileInfo) error {
	if err := files.CheckOwnedBy(info, ownerWanted(info)); err != nil {
		return fmt.Errorf("%w: %w", ErrOwner, err)
	}
	return nil
}

func syncRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
