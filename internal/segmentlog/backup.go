package segmentlog

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/recordlog"
)

// A test changes these: copied runs once a backup or a restore has written
// its copy, named by its path, and before the copy is opened to check it;
// checked runs once a restore's copy passed its check, before its rename;
// parentOpened runs once a copy's parent, named by its path, is open and
// before that path is resolved; syncParent syncs the directory a finished
// copy is named in; renameIn renames a restore's checked copy to its name.
var (
	copied       = func(string) {}
	checked      = func(string) {}
	parentOpened = func(string) {}
	syncParent   = syncRoot
	renameIn     = files.RenameNoReplaceIn
)

// Backup copies the log in dir, of any kind, into dest, a directory it makes
// mode 0700 that must not exist: an empty lock file, each sealed segment as
// its manifest names it, the live segment to its last whole line, the
// SideFile of a log of CheckpointKind when it holds one, and the manifest. dir is judged as a writer judges it, and the copy refused while
// a writer holds the log or whether one does is unknown, as Holding asks it
// without making a file; nothing is written in dir. The copy is opened to
// read, as the log it copied, and refused and removed unless every file in
// it holds the bytes copied. dir and dest are each named as DirOf names them.
// It returns the manifest of the copy.
func Backup(dir, dest string, maxLine int) (Manifest, error) {
	from, to, err := dirsOf(dir, dest)
	if err != nil {
		return Manifest{}, err
	}
	v, err := inspectFree(from, maxLine)
	if err != nil {
		return Manifest{}, err
	}
	t, err := openTarget(to, v)
	if err != nil {
		return Manifest{}, err
	}
	defer t.close()
	m, err := t.fill(v, t.name, imageOf(v))
	if err != nil {
		return Manifest{}, err
	}
	return m, t.synced(to, nil)
}

// Restore copies the log in src, as Backup does, into a new directory beside
// dir in dir's parent. There the live segment, when it holds a line, is
// sealed as a writer seals it at now, so the restored log writes on in a
// segment of its own. The copy is opened to read, bound to src's tenant,
// project, log id and kind, and checked as Backup checks its copy, and only
// then renamed to dir in one step that refuses a dir that exists. A src a
// writer holds, or whose live segment ends in part of a line, which no backup
// does, is refused. A copy refused is removed and dir is left as it was. src
// and dir are each named as DirOf names them. It returns the manifest of the
// log restored.
func Restore(src, dir string, maxLine int, now func() time.Time) (Manifest, error) {
	from, to, err := dirsOf(src, dir)
	if err != nil {
		return Manifest{}, err
	}
	v, err := inspectFree(from, maxLine)
	if err != nil {
		return Manifest{}, err
	}
	if v.live.tail != 0 {
		return Manifest{}, fmt.Errorf("%w: %s: %d byte(s) after the last newline; a backup ends in a whole line",
			ErrLiveTorn, strconv.Quote(from), v.live.tail)
	}
	img, err := sealedImageOf(v, now().UTC().Truncate(time.Second))
	if err != nil {
		return Manifest{}, err
	}
	t, err := openTarget(to, v)
	if err != nil {
		return Manifest{}, err
	}
	defer t.close()
	tmp := "." + t.name + ".restore-" + rand.Text()
	m, err := t.fill(v, tmp, img)
	if err != nil {
		return Manifest{}, err
	}
	checked(filepath.Join(t.dir, tmp))
	placed, err := t.rename(tmp)
	if !placed {
		return Manifest{}, err
	}
	return m, t.synced(to, err)
}

// dirsOf names from and to as DirOf does.
func dirsOf(from, to string) (string, string, error) {
	a, err := DirOf(from)
	if err != nil {
		return "", "", err
	}
	b, err := DirOf(to)
	if err != nil {
		return "", "", err
	}
	return a, b, nil
}

// inspectFree reads the log in dir, of any kind, refusing it unless judgeSource
// passes it, and while a writer holds it or whether one does is unknown.
func inspectFree(dir string, maxLine int) (*view, error) {
	v, err := inspect(settings{Kind: recordlog.KindSegments, Dir: dir, AnyKind: true, MaxLineBytes: maxLine})
	if err != nil {
		return nil, err
	}
	if err := v.judgeSource(); err != nil {
		return nil, err
	}
	held, err := v.Holding().Held()
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %s: %w", ErrHeld, strconv.Quote(dir), err)
	case held:
		return nil, fmt.Errorf("%w: %s", ErrHeld, strconv.Quote(dir))
	}
	return v, nil
}

// image is what a copy holds: the segments its manifest names, the live
// segment's whole lines, and whether it carries the log's SideFile.
type image struct {
	dropped int
	segs    []Segment
	live    stats
	side    bool
}

// imageOf is the log v read, its live segment cut to its last whole line,
// carrying the SideFile of a checkpoint log, whose prune record is part of
// what the log says.
func imageOf(v *view) image {
	return image{dropped: v.dropped, segs: v.segs, live: stats{lines: v.live.lines, bytes: v.live.bytes,
		first: v.live.first, last: v.live.last}, side: v.logKind == CheckpointKind}
}

// sealedImageOf is the log v read with its live segment, when it holds a
// line, sealed at at, as a writer seals: a manifest naming as many segments
// as one may drops its oldest when that is pruned, and is refused otherwise.
func sealedImageOf(v *view, at time.Time) (image, error) {
	img := imageOf(v)
	if img.live.lines == 0 {
		return img, nil
	}
	s := v.liveSegment()
	s.State, s.File, s.SealedAt = StateSealed, segmentFile(s.Seq), at
	dropped, kept := img.dropped, img.segs
	if len(kept) >= maxSegments {
		if kept[0].State != StatePruned {
			return image{}, fmt.Errorf("%w: %d sealed segments; prune some", ErrFull, maxSegments)
		}
		dropped, kept = dropped+1, kept[1:]
	}
	return image{dropped: dropped, segs: append(slices.Clone(kept), s), side: img.side}, nil
}

// target is the directory a copy goes to: its parent, judged and open, the
// parent's path and the copy's name in it.
type target struct {
	parent *os.Root
	dir    string
	name   string
}

// openTarget opens the parent of to and refuses a to that exists, or whose
// parent, past every link its path holds, is the directory of the log v read
// or below it, so a copy writes nothing in it.
func openTarget(to string, v *view) (*target, error) {
	parent, err := openParent(filepath.Dir(to))
	if err != nil {
		return nil, err
	}
	t := &target{parent: parent, dir: filepath.Dir(to), name: filepath.Base(to)}
	err = t.outside(v)
	if err == nil {
		err = t.absent(t.name)
	}
	if err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	return t, nil
}

func (t *target) close() { _ = t.parent.Close() }

// outside refuses a target whose parent, or a directory above it, is the
// directory of the log v read. The parent's path is resolved past every link
// and has to name the directory opened, so the walk climbs real parents.
func (t *target) outside(v *view) error {
	opened, err := t.parent.Stat(".")
	if err != nil {
		return err
	}
	parentOpened(t.dir)
	resolved, err := filepath.EvalSymlinks(t.dir)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrTarget, strconv.Quote(t.dir), err)
	}
	info, err := os.Stat(resolved)
	if err == nil && !os.SameFile(info, opened) {
		return fmt.Errorf("%w: %s changed while it was opened", ErrTarget, strconv.Quote(t.dir))
	}
	for p := resolved; err == nil; p = filepath.Dir(p) {
		if os.SameFile(info, v.dir) {
			return fmt.Errorf("%w: %s is inside the log it copies", ErrTarget, strconv.Quote(filepath.Join(t.dir, t.name)))
		}
		if p == filepath.Dir(p) {
			return nil
		}
		info, err = os.Stat(filepath.Dir(p))
	}
	return err
}

// absent refuses a name the parent holds.
func (t *target) absent(name string) error {
	_, err := t.parent.Lstat(name)
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s exists", ErrTarget, strconv.Quote(filepath.Join(t.dir, name)))
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return err
}

// rename renames the checked copy tmp to the target's name in one step that
// refuses a name anything stands at, and removes tmp when it is refused. It
// reports whether the copy took the name, which an error after the rename
// does not undo.
func (t *target) rename(tmp string) (bool, error) {
	path := strconv.Quote(filepath.Join(t.dir, t.name))
	err := renameIn(t.parent, tmp, t.name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, files.ErrRenamedNotClosed):
		return true, err
	case errors.Is(err, files.ErrExists):
		err = fmt.Errorf("%w: %s exists: %w", ErrTarget, path, err)
	}
	return false, errors.Join(err, t.parent.RemoveAll(tmp))
}

// synced syncs the parent a finished copy at path is named in. A sync that
// fails, or after an error from the step that put the copy there, leaves the
// copy there, checked, which the error says once.
func (t *target) synced(path string, after error) error {
	err := syncParent(t.parent)
	if err != nil {
		err = fmt.Errorf("its parent was not synced: %w", err)
	}
	if err = errors.Join(after, err); err != nil {
		return fmt.Errorf("the copy is in place at %s and checked, but %w", strconv.Quote(path), err)
	}
	return nil
}

// fill makes the directory name in the parent, writes img of the log v read
// into it and checks the copy, removing the directory when either fails. It
// returns the manifest of the copy checked.
func (t *target) fill(v *view, name string, img image) (Manifest, error) {
	if err := t.parent.Mkdir(name, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return Manifest{}, fmt.Errorf("%w: %s exists", ErrTarget, strconv.Quote(filepath.Join(t.dir, name)))
		}
		return Manifest{}, err
	}
	made, err := t.parent.Lstat(name)
	var m Manifest
	if err == nil {
		m, err = t.copyAndCheck(v, name, made, img)
	}
	if err != nil {
		return Manifest{}, errors.Join(err, t.parent.RemoveAll(name))
	}
	return m, nil
}

func (t *target) copyAndCheck(v *view, name string, made fs.FileInfo, img image) (Manifest, error) {
	root, err := openChild(t.parent, name, filepath.Join(t.dir, name))
	if err != nil {
		return Manifest{}, err
	}
	sums, err := copyLog(v, root, img)
	if err = errors.Join(err, root.Close()); err != nil {
		return Manifest{}, err
	}
	path := filepath.Join(t.dir, name)
	copied(path)
	return checkCopy(v, path, made, img, sums)
}

// copyLog writes img of the log v read into the empty directory root holds:
// an empty lock file, each sealed segment, the live segment's whole lines
// under the name img gives them, the SideFile when img carries it, and img's
// manifest. It returns the digest of each file it wrote a segment or the
// SideFile into, by name.
func copyLog(v *view, root *os.Root, img image) (map[string]Digest, error) {
	if err := writeNew(root, LockName, bytes.NewReader(nil)); err != nil {
		return nil, err
	}
	sums := map[string]Digest{}
	for _, s := range v.segs {
		if s.State == StateSealed {
			if err := copySegment(v, root, s, s.Bytes, s.File, sums); err != nil {
				return nil, err
			}
		}
	}
	if err := copyLive(v, root, img, sums); err != nil {
		return nil, err
	}
	if err := copySide(v, root, img, sums); err != nil {
		return nil, err
	}
	body, err := encodeManifest(v.tenant, v.project, v.logID, v.logKind, img.dropped, img.segs)
	if err != nil {
		return nil, err
	}
	if err := writeNew(root, ManifestName, bytes.NewReader(body)); err != nil {
		return nil, err
	}
	return sums, syncRoot(root)
}

// copyLive copies the live segment's whole lines of the log v read under the
// name img gives them, and an empty live segment beside them when img seals
// them.
func copyLive(v *view, root *os.Root, img image, sums map[string]Digest) error {
	live := LiveName
	if len(img.segs) > 0 && img.segs[len(img.segs)-1].Seq == v.liveSegment().Seq {
		live = img.segs[len(img.segs)-1].File
	}
	if err := copySegment(v, root, v.liveSegment(), v.live.bytes, live, sums); err != nil {
		return err
	}
	if live == LiveName {
		return nil
	}
	return copySegment(v, root, Segment{}, 0, LiveName, sums)
}

// copySegment copies the first n bytes of segment s, as v opens it, to the
// file name, and keeps their digest in sums under name. With n zero it opens
// nothing and writes an empty file.
func copySegment(v *view, root *os.Root, s Segment, n int64, name string, sums map[string]Digest) error {
	h := sha256.New()
	var r io.Reader = bytes.NewReader(nil)
	var closeIt func() error
	if n > 0 {
		c, err := v.Open(s)
		if err != nil {
			return err
		}
		r, closeIt = io.NewSectionReader(c, 0, n), c.Close
	}
	err := writeNew(root, name, io.TeeReader(r, h))
	if closeIt != nil {
		err = errors.Join(err, closeIt())
	}
	sums[name] = digestOf(h)
	return err
}

func digestOf(h hash.Hash) Digest {
	var d Digest
	h.Sum(d[:0])
	return d
}

// writeNew writes r under name, which must not exist, mode 0600, synced.
func writeNew(root *os.Root, name string, r io.Reader) error {
	f, err := openJudged(root, name, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	return errors.Join(err, f.Sync(), f.Close())
}

// checkCopy opens the copy at path to read, as bound to the tenant, project,
// log id and kind of the log v read, and refuses it unless it is the
// directory made, names the segments img names with the live segment img
// holds, every segment file in it holds bytes of the digest sums keeps under
// its name, and, when img carries the SideFile, it holds the one copied or,
// none copied, none. It returns the copy's manifest.
func checkCopy(v *view, path string, made fs.FileInfo, img image, sums map[string]Digest) (Manifest, error) {
	c, err := inspect(settings{Kind: recordlog.KindSegments, Dir: path, Tenant: v.tenant, Project: v.project,
		LogID: v.logID, LogKind: v.logKind, MaxLineBytes: v.cfg.MaxLineBytes})
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrCopy, err)
	}
	if !os.SameFile(c.dir, made) {
		return Manifest{}, fmt.Errorf("%w: %s is not the directory made", ErrCopy, strconv.Quote(path))
	}
	want, err := encodeManifest(v.tenant, v.project, v.logID, v.logKind, img.dropped, img.segs)
	if err != nil {
		return Manifest{}, err
	}
	got, err := encodeManifest(c.tenant, c.project, c.logID, c.logKind, c.dropped, c.segs)
	if err != nil {
		return Manifest{}, err
	}
	if !bytes.Equal(got, want) || c.live != img.live {
		return Manifest{}, fmt.Errorf("%w: it names other segments than the log copied", ErrCopy)
	}
	for _, s := range append(slices.Clone(c.segs), c.liveSegment()) {
		if s.State == StateSealed || s.State == StateLive {
			if err := checkWhole(c, s, sums[s.File]); err != nil {
				return Manifest{}, err
			}
		}
	}
	if err := checkSide(c, img, sums); err != nil {
		return Manifest{}, err
	}
	return c.Manifest(), nil
}

// checkWhole refuses a copy whose segment s does not hold bytes of the
// digest want, every byte of the file read.
func checkWhole(c *view, s Segment, want Digest) error {
	f, err := c.Open(s)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCopy, err)
	}
	h := sha256.New()
	_, err = io.Copy(h, io.NewSectionReader(f, 0, f.Size()))
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("%w: %w", ErrCopy, err)
	}
	if digestOf(h) != want {
		return fmt.Errorf("%w: %s does not hold the bytes copied", ErrCopy, s.File)
	}
	return nil
}
