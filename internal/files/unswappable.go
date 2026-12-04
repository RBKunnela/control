package files

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ReadUnswappable is ReadRegular of a file no other account can put a file of
// its own in place of. Before any open it refuses, with ErrNotOneName, a path
// that ends in a separator or whose last element is "." or "..". It walks the
// path of the file's directory, as written, from the root of the file system,
// as WalkJudged does, and refuses with ErrSharedDir any directory on it whose
// permission bits include any of forbidden unless that directory is sticky. In
// a sticky directory whose bits include one, a directory or link the walk
// passes, and the file, must be root's, the directory owner's or this
// process's account's, or it is refused with ErrSharedDirOwner, and the file
// must have one name, or it is refused with ErrSharedDirNames. A symbolic link
// at the name is refused with ErrLink. The last directory is judged again and
// the file opened through one handle to it, and an Lstat of the name must
// describe the file opened, so the file read is in the directory judged and is
// not reached through a link.
func ReadUnswappable(path string, limit int64, forbidden fs.FileMode) ([]byte, error) {
	if !PermissionBits {
		return nil, ErrNoPermissionBits
	}
	if !namesAFile(path) {
		return nil, fmt.Errorf("%w: %q", ErrNotOneName, path)
	}
	judge := unswappableJudge(forbidden)
	name := filepath.Base(path)
	// The directory part is walked as written, not cleaned, so ".." after a
	// link names what the kernel would.
	dir, err := WalkJudged(path[:len(path)-len(name)], judge)
	if err != nil {
		return nil, err
	}
	afterUnswappableWalk(dir)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	d, err := root.Stat(".")
	if err == nil {
		err = judge.Dir(dir, d)
	}
	if err != nil {
		return nil, err
	}
	f, opened, err := openUnswappable(root, name, path)
	if err != nil {
		return nil, err
	}
	if err := judgeSharedFile(dir, d, filepath.Join(dir, name), opened, forbidden); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return readOpened(f, limit, forbidden, anyOwner)
}

// namesAFile reports a path whose last element names an entry of its
// directory: it does not end in a separator, and that element is not "."
// or "..".
func namesAFile(path string) bool {
	if path == "" || os.IsPathSeparator(path[len(path)-1]) {
		return false
	}
	base := filepath.Base(path)
	return base != "." && base != ".."
}

// unswappableJudge refuses a directory whose bits include any of forbidden
// unless it is sticky, and a directory or link in such a sticky directory
// that judgeSharedOwner refuses.
func unswappableJudge(forbidden fs.FileMode) WalkJudge {
	return WalkJudge{
		Dir: func(dir string, info fs.FileInfo) error {
			if perm := info.Mode().Perm(); perm&forbidden != 0 && info.Mode()&fs.ModeSticky == 0 {
				return fmt.Errorf("%w: %q, mode %04o", ErrSharedDir, dir, perm)
			}
			return judgeInParent(dir, info, forbidden)
		},
		Link: func(link string, info fs.FileInfo) error {
			return judgeInParent(link, info, forbidden)
		},
	}
}

// judgeInParent is judgeSharedOwner of entry in the directory that holds it.
func judgeInParent(entry string, info fs.FileInfo, forbidden fs.FileMode) error {
	dir := filepath.Dir(entry)
	d, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	return judgeSharedOwner(dir, d, entry, info, forbidden)
}

// judgeSharedOwner refuses entry, named name, when its directory's bits
// include any of forbidden, which the walk lets pass only when the directory
// is sticky, and neither root, the directory's owner nor this process's
// account owns it: the sticky bit keeps another account from replacing a
// name, not from creating it first.
func judgeSharedOwner(dir string, d fs.FileInfo, name string, entry fs.FileInfo, forbidden fs.FileMode) error {
	if d.Mode().Perm()&forbidden == 0 {
		return nil
	}
	dirOwner, dirNamed := ownerOf(d)
	owner, named := ownerOf(entry)
	switch {
	case !dirNamed || !named:
		return fmt.Errorf("%w: %q in %q", ErrOwnerUnknown, name, dir)
	case owner != 0 && owner != dirOwner && owner != thisAccount():
		return fmt.Errorf("%w: %q is uid %d's, the directory %q uid %d's", ErrSharedDirOwner, name, owner, dir, dirOwner)
	}
	return nil
}

// judgeSharedFile is judgeSharedOwner of the file, which in such a directory
// must also have one name: a hard link lets another account put a file it
// does not own under the name.
func judgeSharedFile(dir string, d fs.FileInfo, name string, file fs.FileInfo, forbidden fs.FileMode) error {
	if err := judgeSharedOwner(dir, d, name, file, forbidden); err != nil || d.Mode().Perm()&forbidden == 0 {
		return err
	}
	switch one, named := singleName(file); {
	case !named:
		return fmt.Errorf("%w: %q in %q", ErrOwnerUnknown, name, dir)
	case !one:
		return fmt.Errorf("%w: %q in %q", ErrSharedDirNames, name, dir)
	}
	return nil
}

// openUnswappable opens name in root unless a symbolic link stands there, and
// refuses it with ErrNotJudged unless it is the entry an Lstat of the name
// described. It returns the file and what its descriptor states.
func openUnswappable(root *os.Root, name, path string) (*os.File, fs.FileInfo, error) {
	entry, err := root.Lstat(name)
	switch {
	case err != nil:
		return nil, nil, err
	case entry.Mode()&fs.ModeSymlink != 0:
		return nil, nil, ErrLink
	}
	beforeUnswappableOpen(root, name)
	f, err := root.OpenFile(name, os.O_RDONLY|nonBlocking, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err == nil && !os.SameFile(opened, entry) {
		err = fmt.Errorf("%w: %s", ErrNotJudged, path)
	}
	if err != nil {
		return nil, nil, errors.Join(err, f.Close())
	}
	return f, opened, nil
}

// thisAccount is the account whose entries a sticky shared directory may
// hold; a test names another.
var thisAccount = os.Geteuid

// afterUnswappableWalk runs between ReadUnswappable's walk and its open of
// the directory the walk reached; a test puts another directory there.
var afterUnswappableWalk = func(string) {}

// beforeUnswappableOpen runs between ReadUnswappable's Lstat of the name and
// its open; a test puts another entry there.
var beforeUnswappableOpen = func(*os.Root, string) {}
