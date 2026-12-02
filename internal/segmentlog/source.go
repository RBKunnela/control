package segmentlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/guardana/control/internal/files"
)

// judgeSource refuses the directory v read, as a copy's source, where a
// writer of this package would refuse it: a parent another account could
// replace it in, a directory or file the group or others may write or of
// another account, a name no writer leaves, and a sealed segment's file the
// manifest names neither sealed nor pruned. A temporary file a crash left of
// a manifest is judged as a file and passed over, as it is not copied.
func (v *view) judgeSource() error {
	parent, err := openParent(filepath.Dir(v.cfg.Dir))
	if err != nil {
		return err
	}
	if err := parent.Close(); err != nil {
		return err
	}
	root, err := v.openInspected()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := judge(v.dir, true); err != nil {
		return fmt.Errorf("%s: %w", strconv.Quote(v.cfg.Dir), err)
	}
	all, err := names(root)
	if err != nil {
		return err
	}
	for _, name := range all {
		if err := v.judgeName(root, name); err != nil {
			return err
		}
	}
	return nil
}

// judgeName refuses the entry name of the directory root holds, the one v
// read, as judgeSource says.
func (v *view) judgeName(root *os.Root, name string) error {
	seq, sealed := segmentSeq(name)
	switch {
	case files.IsTemp(name):
	case sealed && (seq <= v.dropped || seq > v.dropped+len(v.segs)):
		return fmt.Errorf("%w: %s holds %s, which it does not name", ErrManifest, strconv.Quote(v.cfg.Dir), name)
	case !sealed && name != LockName && name != ManifestName && name != LiveName:
		return fmt.Errorf("%w: %s: %q is no name a writer of this log leaves", ErrDirectory, strconv.Quote(v.cfg.Dir), name)
	}
	info, err := root.Lstat(name)
	if err == nil {
		err = judge(info, false)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", strconv.Quote(v.cfg.Dir), err)
	}
	return nil
}
