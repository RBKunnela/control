package segmentlog

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"

	"github.com/guardana/control/internal/recordlog"
)

// view is a log as a reader finds it, holding no lock and writing nothing: the
// manifest, and the live segment's whole lines when it was read. A writer may
// seal or prune while a view is held; Open notices a segment that moved.
type view struct {
	cfg     settings
	dir     os.FileInfo
	tenant  string
	project string
	logID   string
	logKind string
	dropped int
	segs    []Segment
	live    stats
}

// inspected runs between inspect's read of the manifest and its open of the
// live file, where a writer may seal; a test seals there.
var inspected = func() {}

// inspect reads the log in cfg.Dir as it is: a manifest is required, and a
// live segment is read to its last newline. A Tenant or Project given has to
// be the manifest's, and so has a LogKind given; with neither a LogID nor a
// LogKind, a log either names is refused unless AnyKind is set. The manifest
// is read again once the live file was read, or found absent: one naming a
// segment the first read did not means the live segment was sealed since,
// and the file read may be the next one, so the view is ErrMoved. Nothing is
// created, cut or removed.
func inspect(cfg settings) (*view, error) {
	if err := cfg.checkShared(); err != nil {
		return nil, err
	}
	root, err := openLogDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	v, err := readView(root, cfg)
	if err != nil {
		return nil, err
	}
	v.dir = dir
	inspected()
	f, err := openRead(root, LiveName)
	if errors.Is(err, fs.ErrNotExist) {
		if err := v.stillLive(root); err != nil {
			return nil, err
		}
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if v.live, err = scan(f, cfg.MaxLineBytes, nil); err != nil {
		return nil, fmt.Errorf("%s: %w", LiveName, err)
	}
	if err := v.stillLive(root); err != nil {
		return nil, err
	}
	return v, nil
}

// readView reads the manifest in root as a view with no live segment read.
func readView(root *os.Root, cfg settings) (*view, error) {
	raw, ok, err := readManifest(root)
	switch {
	case err != nil:
		return nil, err
	case !ok:
		return nil, fmt.Errorf("%w: %s holds no %s, so it is no segment log", ErrManifest, cfg.Dir, ManifestName)
	}
	m, err := decodeManifest(raw)
	if err != nil {
		return nil, err
	}
	if (cfg.Tenant != "" || cfg.Project != "") && (m.tenant != cfg.Tenant || m.project != cfg.Project) {
		return nil, fmt.Errorf("%w: it is bound to tenant %q and project %q", ErrBinding, m.tenant, m.project)
	}
	if err := cfg.readsNamed(m.logID, m.kind); err != nil {
		return nil, err
	}
	return &view{cfg: cfg, tenant: m.tenant, project: m.project, logID: m.logID, logKind: m.kind, dropped: m.dropped,
		segs: m.segs}, nil
}

// readsNamed refuses a log named logID, of kind, that the reader cfg does
// not ask for: another log id or kind than one it gives, or, giving
// neither and not reading any kind, a log either names.
func (cfg settings) readsNamed(logID, kind string) error {
	switch {
	case cfg.LogID != "" && logID != cfg.LogID:
		return fmt.Errorf("%w: it is %s, not the log id asked for", ErrBinding, namedBy(logID))
	case cfg.LogKind != "" && kind != cfg.LogKind:
		return fmt.Errorf("%w: a reader of a log of %q reads a log of %q", ErrLogKind, cfg.LogKind, kind)
	case cfg.LogID == "" && cfg.LogKind == "" && !cfg.AnyKind && (logID != "" || kind != ""):
		return fmt.Errorf("%w: a reader given no log id or kind reads a log %s, of kind %q", ErrLogKind, namedBy(logID), kind)
	}
	return nil
}

// sealPending refuses, as moved, the live file of a view read after a seal
// named the live segment sealed and before it renamed the file: the newest
// sealed segment has no file, and the live file begins with that segment's
// first line, or the file opened is that segment's now. Only an open of the
// live file is refused, so a reader of the manifest alone, and the writer
// that completes the seal, still read it.
func (v *view) sealPending(root *os.Root, f *os.File) error {
	if len(v.segs) == 0 || v.live.lines == 0 {
		return nil
	}
	s := v.segs[len(v.segs)-1]
	if s.State != StateSealed || v.live.first != s.First {
		return nil
	}
	at, err := root.Lstat(s.File)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w: segment %d is sealed and its file not yet renamed", ErrMoved, s.Seq)
	case err != nil:
		return err
	}
	held, err := f.Stat()
	switch {
	case err != nil:
		return err
	case os.SameFile(held, at):
		return fmt.Errorf("%w: the live file opened was renamed segment %d", ErrMoved, s.Seq)
	}
	return nil
}

// openRead opens name in root to read it, refusing anything but a regular
// file, a link at the name included, without waiting on a named pipe.
func openRead(root *os.Root, name string) (*os.File, error) {
	before, err := root.Lstat(name)
	switch {
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrDirectory, name)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, err
	}
	if after, err := f.Stat(); err != nil || !os.SameFile(before, after) {
		return nil, errors.Join(fmt.Errorf("%w: %s", ErrMoved, name), err, f.Close())
	}
	return f, nil
}

func (v *view) liveSegment() Segment {
	s := v.live.segment(StateLive)
	s.Seq, s.File = v.dropped+len(v.segs)+1, LiveName
	return s
}

// Manifest is the log as the view found it, with the bytes after the live
// segment's last newline as its Tail.
func (v *view) Manifest() Manifest {
	m := Manifest{Tenant: v.tenant, Project: v.project, LogID: v.logID, LogKind: v.logKind, Dropped: v.dropped,
		Segments: slices.Clone(v.segs), Live: v.liveSegment(), Retained: v.live.bytes, Tail: v.live.tail}
	for _, s := range v.segs {
		if s.State == StateSealed {
			m.Retained += s.Bytes
		}
	}
	return m
}

// Stats is what the view found, its bounds those it was opened with.
func (v *view) Stats() recordlog.Stats { return statsOf(v.Manifest(), v.cfg.bounds(), 0) }

// Locate answers for the segment key names.
func (v *view) Locate(key Digest) SegmentAnswer {
	return locate(v.logID, v.segs, v.liveSegment(), key)
}

// After is the segment that follows seq, sealed or live; Unknown when there is
// none, and Pruned when it was pruned.
func (v *view) After(seq int) SegmentAnswer {
	i := seq - v.dropped
	switch {
	case i < 0:
		return recordlog.NotFound(fmt.Sprintf("segment %d was dropped", seq))
	case i < len(v.segs):
		return recordlog.Found(v.segs[i])
	case i == len(v.segs):
		return recordlog.Found(v.liveSegment())
	default:
		return recordlog.NotFound(fmt.Sprintf("no segment follows %d", seq))
	}
}

// First is the first segment not pruned: the first sealed one, or the live
// one when every sealed one was pruned.
func (v *view) First() SegmentAnswer {
	for _, s := range v.segs {
		if s.State == StateSealed {
			return recordlog.Found(s)
		}
	}
	return recordlog.Found(v.liveSegment())
}

// content is a segment's file as opened, read to the length a reader takes.
type content struct {
	*io.SectionReader
	f *os.File
}

func (c content) Close() error {
	if c.f == nil {
		return nil
	}
	return c.f.Close()
}

// Open opens the file of a sealed or the live segment s, to the length a
// reader takes. A sealed segment is read whole first and refused unless it
// holds what the manifest names it with. A live segment that no longer
// begins with the line it began with when the view was read, or whose
// manifest, read again once the file is open, names a segment the view did
// not, was sealed since, and is ErrMoved; so is one a seal named sealed and
// has not yet renamed, a sealed segment pruned since, and any segment once
// the path no longer names the directory inspected. A live segment that held
// no line and has no file is empty.
func (v *view) Open(s Segment) (recordlog.Content, error) {
	if s.State != StateSealed && s.State != StateLive {
		return nil, fmt.Errorf("%w: segment %d is %s", ErrPrune, s.Seq, s.State)
	}
	root, err := v.openInspected()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := openRead(root, s.File)
	if errors.Is(err, fs.ErrNotExist) {
		if s.State == StateLive {
			if moved := v.stillLive(root); moved != nil {
				return nil, moved
			}
			if s.Lines == 0 {
				return content{SectionReader: io.NewSectionReader(eof{}, 0, 0)}, nil
			}
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrMoved, s.File, err)
	}
	if err != nil {
		return nil, err
	}
	size, err := v.check(f, s)
	if err == nil && s.State == StateLive {
		err = errors.Join(v.stillLive(root), v.sealPending(root, f))
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return content{SectionReader: io.NewSectionReader(f, 0, size), f: f}, nil
}

// openLogDir opens the directory dir, named as DirOf names it, as openDir
// opens it for a writer.
func openLogDir(dir string) (*os.Root, error) {
	return os.OpenRoot(dir + string(os.PathSeparator) + ".")
}

// openInspected opens the directory at the path, refusing as moved one that
// is not the directory inspected.
func (v *view) openInspected() (*os.Root, error) {
	root, err := openLogDir(v.cfg.Dir)
	if err != nil {
		return nil, err
	}
	at, err := root.Stat(".")
	switch {
	case err != nil:
	case v.dir == nil || !os.SameFile(at, v.dir):
		err = fmt.Errorf("%w: %s no longer names the directory inspected", ErrMoved, v.cfg.Dir)
	default:
		return root, nil
	}
	return nil, errors.Join(err, root.Close())
}

// eof is what an empty segment reads.
type eof struct{}

func (eof) ReadAt([]byte, int64) (int, error) { return 0, io.EOF }

// stillLive refuses, as moved, a manifest that names more segments than the
// view's. A seal names the live segment in the manifest before it renames the
// file, so a live file opened while the manifest still names no more is the
// view's live segment.
func (v *view) stillLive(root *os.Root) error {
	raw, ok, err := readManifest(root)
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("%w: %s is gone", ErrMoved, ManifestName)
	}
	m, err := decodeManifest(raw)
	if err != nil {
		return err
	}
	if m.dropped+len(m.segs) != v.dropped+len(v.segs) {
		return fmt.Errorf("%w: a segment was sealed since the view was read", ErrMoved)
	}
	return nil
}

// check reads what it must of the open file of s to know it is s.
func (v *view) check(f *os.File, s Segment) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	st, err := scan(f, v.cfg.MaxLineBytes, nil)
	switch {
	case err != nil:
		return 0, fmt.Errorf("%s: %w", s.File, err)
	case s.State == StateSealed && !st.matches(s):
		return 0, fmt.Errorf("%w: %s does not hold what the manifest names it with", ErrManifest, s.File)
	case s.State == StateLive && s.Lines > 0 && (st.lines == 0 || st.first != s.First):
		return 0, fmt.Errorf("%w: %s no longer begins with the line it began with", ErrMoved, s.File)
	}
	return info.Size(), nil
}

// Holding asks whether a writer holds the log now: first the lock on the
// directory itself, which a writer holds for its whole life and no change to
// a name in it drops, opened through the directory inspected; then the lock
// file's and the live file's, which a writer locks too. Held when any is
// held. Unknown when the directory at the path is no longer the one
// inspected, when a lock cannot be asked, or when the lock file is missing,
// as a writer makes it before the manifest and so it was removed. Free only
// when every lock asked is free; a missing live file asks nothing.
func (v *view) Holding() recordlog.Holding {
	root, err := openLogDir(v.cfg.Dir)
	if err != nil {
		return recordlog.HoldingUnknown
	}
	defer func() { _ = root.Close() }()
	if dir := v.dirHolding(root); dir != recordlog.HoldingFree {
		return dir
	}
	lock := heldAt(root, LockName, recordlog.HoldingUnknown)
	if lock == recordlog.HoldingHeld {
		return lock
	}
	live := heldAt(root, LiveName, recordlog.HoldingFree)
	switch {
	case live == recordlog.HoldingHeld:
		return live
	case lock == recordlog.HoldingUnknown:
		return lock
	}
	return live
}

// dirHolding asks the lock on the directory root holds, unknown unless it is
// the directory inspected.
func (v *view) dirHolding(root *os.Root) recordlog.Holding {
	d, err := root.Open(".")
	if err != nil {
		return recordlog.HoldingUnknown
	}
	defer func() { _ = d.Close() }()
	if info, err := d.Stat(); err != nil || v.dir == nil || !os.SameFile(info, v.dir) {
		return recordlog.HoldingUnknown
	}
	held, err := HeldByWriter(d)
	switch {
	case err != nil:
		return recordlog.HoldingUnknown
	case held:
		return recordlog.HoldingHeld
	}
	return recordlog.HoldingFree
}

// heldAt asks whether a writer holds the lock of the file at name in root,
// answering absent when there is no such file.
func heldAt(root *os.Root, name string, absent recordlog.Holding) recordlog.Holding {
	f, err := openRead(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return absent
	}
	if err != nil {
		return recordlog.HoldingUnknown
	}
	defer func() { _ = f.Close() }()
	held, err := HeldByWriter(f)
	switch {
	case err != nil:
		return recordlog.HoldingUnknown
	case held:
		return recordlog.HoldingHeld
	}
	return recordlog.HoldingFree
}
