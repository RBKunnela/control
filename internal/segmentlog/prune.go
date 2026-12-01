package segmentlog

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/guardana/control/internal/recordlog"
)

// Pruned is what a Prune left: the log's manifest before and after it.
type Pruned struct {
	Before, After recordlog.Manifest
}

// Prune prunes the sealed segments through the one numbered through of the
// log in dir, whatever its consumer writes in it, as an operator decides. It
// holds the log as its writer does, bound as its manifest binds it and named
// as it names it, so a writer holding it refuses the prune; it appends
// nothing and reads no line but to check each sealed segment against the
// manifest, under the line bound maxLine.
func Prune(dir string, through, maxLine int, now func() time.Time) (Pruned, error) {
	dir, err := DirOf(dir)
	if err != nil {
		return Pruned{}, err
	}
	v, err := Inspect(recordlog.Config{Kind: recordlog.KindSegments, Location: dir, AnyKind: true,
		Bounds: recordlog.Bounds{MaxLineBytes: maxLine}})
	if err != nil {
		return Pruned{}, err
	}
	m := v.Manifest()
	l, err := Open(recordlog.Config{Kind: recordlog.KindSegments, Location: dir, Tenant: m.Tenant, Project: m.Project,
		LogID: m.LogID, LogKind: m.LogKind, Bounds: recordlog.Bounds{MaxLineBytes: maxLine}, Now: now}, Options{OpenLive: openUnwritten})
	if err != nil {
		return Pruned{}, err
	}
	out := Pruned{Before: l.Manifest()}
	err = l.Prune(through)
	out.After = l.Manifest()
	return out, errors.Join(err, l.Close())
}

// unwritten is a live segment a log opened to prune holds and never writes.
type unwritten struct {
	root *os.Root
	f    *os.File
	info fs.FileInfo
}

func openUnwritten(root *os.Root, name string) (LiveFile, error) {
	f, err := openJudged(root, name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	if err := Lock(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return unwritten{root: root, f: f, info: info}, nil
}

func (u unwritten) AppendLines(context.Context, []byte) error {
	return fmt.Errorf("%w: a log opened to prune takes no line", ErrConfig)
}

// Check refuses a live file another file replaced or whose length changed.
func (u unwritten) Check() error {
	now, err := u.root.Lstat(LiveName)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrLiveChanged, err)
	case !os.SameFile(now, u.info) || now.Size() != u.info.Size():
		return fmt.Errorf("%w: the live file changed while the log was held to prune", ErrLiveChanged)
	}
	return nil
}

func (u unwritten) Close() error { return u.f.Close() }
