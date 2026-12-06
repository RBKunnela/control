package segmentlog

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// sideCopying runs before copySide opens the SideFile of the log in the
// directory it names; a test changes the file there.
var sideCopying = func(string) {}

// judgeSide refuses a SideFile that is not a regular file of this account
// the group and others cannot write, with one name.
func judgeSide(info fs.FileInfo) error {
	if err := judge(info, false); err != nil {
		return err
	}
	if !singleName(info) {
		return fmt.Errorf("%w: %s has another name", ErrDirectory, SideFile)
	}
	return nil
}

// copySide copies the SideFile of the log v read, when img carries it and
// the log holds one, into the copy root holds, judged as a writer judges it,
// and keeps its digest in sums under its name.
func copySide(v *view, root *os.Root, img image, sums map[string]Digest) error {
	if !img.side {
		return nil
	}
	sideCopying(v.cfg.Dir)
	src, err := v.openInspected()
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	f, err := openRead(src, SideFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err == nil {
		err = judgeSide(info)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", SideFile, err)
	}
	h := sha256.New()
	if err := writeNew(root, SideFile, io.TeeReader(f, h)); err != nil {
		return err
	}
	sums[SideFile] = digestOf(h)
	return nil
}

// checkSide refuses a copy c of an img that carries the SideFile when its
// SideFile is not the one copied: absent when one was, present when none
// was, or holding other bytes.
func checkSide(c *view, img image, sums map[string]Digest) error {
	if !img.side {
		return nil
	}
	root, err := c.openInspected()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCopy, err)
	}
	defer func() { _ = root.Close() }()
	want, copied := sums[SideFile]
	f, err := openRead(root, SideFile)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !copied:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w: it holds no %s, and one was copied", ErrCopy, SideFile)
	case err != nil:
		return fmt.Errorf("%w: %w", ErrCopy, err)
	}
	defer func() { _ = f.Close() }()
	if !copied {
		return fmt.Errorf("%w: it holds a %s that was not copied", ErrCopy, SideFile)
	}
	return sideHolds(f, want)
}

// sideHolds refuses a copy's SideFile f that judgeSide refuses or whose
// bytes are not of the digest want.
func sideHolds(f *os.File, want Digest) error {
	info, err := f.Stat()
	if err == nil {
		err = judgeSide(info)
	}
	h := sha256.New()
	if err == nil {
		_, err = io.Copy(h, f)
	}
	switch {
	case err != nil:
		return fmt.Errorf("%w: %s: %w", ErrCopy, SideFile, err)
	case digestOf(h) != want:
		return fmt.Errorf("%w: %s does not hold the bytes copied", ErrCopy, SideFile)
	}
	return nil
}
