package segmentlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/recordlog"
)

// JudgeDir refuses the log directory dir, reading only, where a writer's
// open would refuse it, as judgeSource judges a copy's source: a parent
// another account could replace it in, a link or a directory the group or
// others may reach or of another account, and a name no writer leaves, a
// file judged as a writer judges it and a sealed segment's name against the
// manifest, none when there is none. Where a writer reads or removes a file
// without judging it, a manifest or a temporary file a crash left, it
// refuses one the group or others may write. It takes no lock and makes,
// cuts and removes nothing. dir is named as DirOf names it; an absent dir
// is an error matching fs.ErrNotExist.
func JudgeDir(dir string, maxLine int) error {
	abs, err := DirOf(dir)
	if err != nil {
		return err
	}
	info, manifest, err := statDir(abs)
	if err != nil {
		return err
	}
	v := &view{cfg: settings{Kind: recordlog.KindSegments, Dir: abs, AnyKind: true, MaxLineBytes: maxLine}, dir: info}
	if manifest {
		if v, err = inspect(v.cfg); err != nil {
			return err
		}
	}
	return v.judgeSource()
}

// statDir judges the parent of abs as a writer does, refuses an abs that is
// a link or not a directory, and reports its entry's info and whether it
// holds a manifest.
func statDir(abs string) (fs.FileInfo, bool, error) {
	parent, err := openParent(filepath.Dir(abs))
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = parent.Close() }()
	name := filepath.Base(abs)
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("%w: %s is a link or not a directory", ErrDirectory, strconv.Quote(abs))
	}
	_, err = parent.Lstat(filepath.Join(name, ManifestName))
	if errors.Is(err, fs.ErrNotExist) {
		return info, false, nil
	}
	return info, err == nil, err
}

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
	case name == NestedDir:
		return v.inDir(nestedDir(root))
	case name == SideFile:
		return v.inDir(sideFile(root))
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
	return v.inDir(err)
}

// inDir names the log's directory in err, nil when err is.
func (v *view) inDir(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", strconv.Quote(v.cfg.Dir), err)
}
