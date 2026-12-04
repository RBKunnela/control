package gatewayconfig

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/guardana/control/internal/files"
)

// resolveJudged resolves path a component at a time from the root of the
// file system, following each link it meets, and judges every entry it
// passes: each directory and each link has to be the plane's account's or
// root's, and no directory may let another account write it unless it is
// sticky or a directory of root's on a read-only mount. Whoever may change
// any of them could put a file of their own at the path. The path is walked
// as given, never cleaned first, so ".." after a link names the parent of
// what the link reached, as the kernel takes it. It returns the path the walk
// reached, which holds no link.
func resolveJudged(path string) (string, error) {
	return files.WalkJudged(path, configJudge)
}

// configJudge is the configuration's: whoever may change a directory or a
// link on its path, other than the plane's account and root, is refused.
var configJudge = files.WalkJudge{Dir: judgeTraversed, Link: judgeConfigLink}

const separator = string(filepath.Separator)

// judgeConfigLink refuses a link on the configuration's path that an account
// other than the plane's or root owns: its owner may point it anywhere.
func judgeConfigLink(link string, info fs.FileInfo) error {
	if err := checkConfigOwner(info); err != nil {
		return fmt.Errorf("the link %s: %w", link, err)
	}
	return nil
}

// judgeTraversed judges a directory the path passes. A sticky directory lets
// nobody but an entry's owner replace the entry, and every entry the walk
// takes from it is judged by its owner in turn.
func judgeTraversed(dir string, info fs.FileInfo) error {
	if err := checkConfigOwner(info); err != nil {
		return fmt.Errorf("the directory %s: %w", dir, err)
	}
	if info.Mode()&fs.ModeSticky != 0 || othersMayWrite(info) == nil {
		return nil
	}
	configStep(stepDirLooked)
	d, err := files.OpenDir(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	opened, err := d.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("the directory %s %w", dir, errChanged)
	}
	if err := judgeDirMode(d, opened); err != nil {
		return fmt.Errorf("the directory %s: %w", dir, err)
	}
	return nil
}

// judgeDirMode refuses an opened directory another account may write, unless
// it is sticky, or root's and on a read-only mount, where no account may
// write it through this mount whatever its mode says. A read-only mount is
// taken as its owner's word: a directory of another account's mounted
// read-only could be written through another mount by that account. A mount
// whose flags cannot be read is refused.
func judgeDirMode(d *os.File, info fs.FileInfo) error {
	if info.Mode()&fs.ModeSticky != 0 {
		return nil
	}
	why := othersMayWrite(info)
	if why == nil {
		return nil
	}
	if uid, named := ownerOf(info); !named || uid != 0 {
		return fmt.Errorf("%w; it is not sticky, nor root's on a read-only mount", why)
	}
	ro, err := onReadOnlyMount(d)
	switch {
	case err != nil:
		return fmt.Errorf("%w, on a mount whose flags cannot be read: %w", why, err)
	case !ro:
		return fmt.Errorf("%w; it is not sticky, nor on a read-only mount", why)
	}
	return nil
}
