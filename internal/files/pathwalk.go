package files

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// MaxLinks bounds the links one path may pass, as the kernel bounds its own
// lookup, so a loop of links is refused rather than followed.
const MaxLinks = 40

// WalkJudge judges the entries a walk passes: Dir the root and every
// directory the walk enters, Link every link before it is followed. The entry
// the walk ends at, unless it is a directory, is the caller's to judge.
type WalkJudge struct {
	Dir  func(path string, info fs.FileInfo) error
	Link func(path string, info fs.FileInfo) error
}

// WalkJudged resolves path a component at a time from the root of the file
// system, following each link it meets, and judges every entry it passes by
// judge. The path is walked as given, never cleaned first, so ".." after a
// link names the parent of what the link reached, as the kernel takes it. It
// returns the path the walk reached, which holds no link.
func WalkJudged(path string, judge WalkJudge) (string, error) {
	abs := path
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		abs = wd + separator + path
	}
	top, err := os.Lstat(separator)
	if err != nil {
		return "", err
	}
	if err := judge.Dir(separator, top); err != nil {
		return "", err
	}
	w := &pathWalk{at: separator, isDir: true, pending: strings.Split(abs, separator), judge: judge}
	for len(w.pending) > 0 {
		if err := w.step(); err != nil {
			return "", err
		}
	}
	return w.at, nil
}

const separator = string(filepath.Separator)

// pathWalk is a walk under way: the path reached, which holds no link,
// whether it is a directory, the links passed, the names still to take, and
// how each entry passed is judged.
type pathWalk struct {
	at      string
	isDir   bool
	links   int
	pending []string
	judge   WalkJudge
}

// step takes the next name.
func (w *pathWalk) step() error {
	name := w.pending[0]
	w.pending = w.pending[1:]
	switch {
	case !w.isDir:
		return fmt.Errorf("%s: %w", w.at, ErrNotDirectory)
	case name == "" || name == ".":
		return nil
	case name == "..":
		w.at = filepath.Dir(w.at)
		return nil
	}
	next := filepath.Join(w.at, name)
	info, err := os.Lstat(next)
	if err != nil {
		return err
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return w.follow(next, info)
	case info.IsDir():
		if err := w.judge.Dir(next, info); err != nil {
			return err
		}
		w.at = next
	default:
		w.at, w.isDir = next, false
	}
	return nil
}

// follow puts the names link's target holds before the names still to take,
// from the root where the target is absolute.
func (w *pathWalk) follow(link string, info fs.FileInfo) error {
	if w.links++; w.links > MaxLinks {
		return fmt.Errorf("%s: %w: more than %d", link, ErrTooManyLinks, MaxLinks)
	}
	if err := w.judge.Link(link, info); err != nil {
		return err
	}
	target, err := os.Readlink(link)
	if err != nil {
		return err
	}
	if filepath.IsAbs(target) {
		w.at = separator
	}
	w.pending = append(strings.Split(target, separator), w.pending...)
	return nil
}
