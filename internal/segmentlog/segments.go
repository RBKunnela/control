package segmentlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"

	"github.com/guardana/control/internal/files"
)

// fsOps are the steps a seal and a prune take on the directory, so a test
// can stop either after any one of them, as a crash would.
type fsOps struct {
	replace func(root *os.Root, name string, body []byte) error
	rename  func(root *os.Root, from, to string) error
	remove  func(root *os.Root, name string) error
	sync    func(root *os.Root) error
}

var osOps = fsOps{
	replace: func(root *os.Root, name string, body []byte) error { return files.ReplaceIn(root, name, body, 0o600) },
	rename:  (*os.Root).Rename,
	remove:  (*os.Root).Remove,
	sync:    syncRoot,
}

func syncRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// segments is the default kind: the directory held under its own lock and
// its lock file's, the manifest as last written, and the live segment.
type segments struct {
	mu   sync.Mutex
	cfg  settings
	root *os.Root
	// held is the directory opened through root, its lock the one no
	// unlink or replace of a name in it can drop.
	held *os.File
	lock *os.File
	// logID is the name the manifest gives the log, empty for none, and
	// logKind the records it names the log made to hold.
	logID, logKind string
	// dropped is how many segments before segs were pruned and their
	// tombstones dropped.
	dropped int
	segs    []Segment
	// live is the live segment's whole lines; file is its open file, nil
	// until the first append when no live segment was found.
	live   stats
	file   LiveFile
	failed error
	closed bool
	ops    fsOps
	// most is the entries a seal keeps the manifest within; a test lowers it
	// to reach the bound with few segment files.
	most int
	// refused counts the appends the byte bound refused.
	refused uint64
}

// check refuses a configuration no writer opens with.
func (cfg *settings) check() error {
	if err := cfg.checkShared(); err != nil {
		return err
	}
	switch {
	case cfg.OpenLive == nil || cfg.Now == nil:
		return fmt.Errorf("%w: no live segment opener or no clock", ErrConfig)
	case (cfg.LogID == "") != (cfg.LogKind == ""):
		return fmt.Errorf("%w: a writer gives a log id and a log kind together, or neither", ErrConfig)
	case cfg.AnyKind:
		return fmt.Errorf("%w: a writer opens a log of one kind, never any", ErrConfig)
	case cfg.SegmentBytes == 0 && cfg.MaxBytes == 0:
	case cfg.SegmentBytes < 1 || cfg.MaxBytes/2 < cfg.SegmentBytes:
		return fmt.Errorf("%w: a segment bound of %d and a log bound of %d; the log bound is at least twice the segment's",
			ErrConfig, cfg.SegmentBytes, cfg.MaxBytes)
	}
	if err := checkBinding(cfg.Tenant, cfg.Project); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return nil
}

func openSegments(cfg settings) (*segments, error) { return openWith(cfg, osOps) }

func openWith(cfg settings, ops fsOps) (*segments, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if !files.PermissionBits {
		return nil, ErrNoPermissionBits
	}
	root, err := openDir(cfg.Dir, ops.sync)
	if err != nil {
		return nil, err
	}
	l := &segments{cfg: cfg, root: root, ops: ops, most: cfg.MaxSegments}
	if err := l.claim(); err != nil {
		return nil, errors.Join(err, l.release())
	}
	return l, nil
}

// release closes what the log holds, writing nothing.
func (l *segments) release() error {
	var errs []error
	if l.file != nil {
		errs = append(errs, l.file.Close())
		l.file = nil
	}
	if l.lock != nil {
		errs = append(errs, l.lock.Close())
		l.lock = nil
	}
	if l.held != nil {
		errs = append(errs, l.held.Close())
		l.held = nil
	}
	if l.root != nil {
		errs = append(errs, l.root.Close())
		l.root = nil
	}
	return errors.Join(errs...)
}

// found is what a directory holds besides its lock file.
type found struct {
	manifest, live bool
	sealed         map[int]bool
}

// claim locks the directory and then its lock file, which a reader of an
// older build asks, reads its names and its manifest, completes a seal or a
// prune a crash left part way, checks every segment against the manifest,
// and opens the live segment.
func (l *segments) claim() error {
	var err error
	if l.held, err = l.root.Open("."); err != nil {
		return err
	}
	if err := Lock(l.held); err != nil {
		return err
	}
	if l.lock, err = openJudged(l.root, LockName, os.O_RDWR|os.O_CREATE); err != nil {
		return err
	}
	if err := Lock(l.lock); err != nil {
		return err
	}
	have, err := l.survey()
	if err != nil {
		return err
	}
	if err := l.loadManifest(have); err != nil {
		return err
	}
	if err := l.completePrunes(have); err != nil {
		return err
	}
	if err := l.completeSeal(&have); err != nil {
		return err
	}
	for _, s := range l.segs {
		if s.State == StateSealed {
			if err := l.verify(s, l.cfg.Visit); err != nil {
				return err
			}
		}
	}
	return l.openLive(have)
}

// survey sorts the directory's names. A temporary file is what a crash left
// of a manifest being written, and is removed; any name no writer of this
// package leaves is refused.
func (l *segments) survey() (found, error) {
	all, err := names(l.root)
	if err != nil {
		return found{}, err
	}
	have := found{sealed: map[int]bool{}}
	for _, name := range all {
		seq, sealed := segmentSeq(name)
		switch {
		case name == LockName:
		case name == ManifestName:
			have.manifest = true
		case name == LiveName:
			have.live = true
		case sealed:
			have.sealed[seq] = true
		case files.IsTemp(name):
			if err := l.root.Remove(name); err != nil {
				return found{}, fmt.Errorf("removing a manifest a crash left part written: %w", err)
			}
		default:
			return found{}, fmt.Errorf("%w: %q is no name a writer of this log leaves", ErrDirectory, name)
		}
	}
	return have, nil
}

// loadManifest reads the manifest, or writes the first one, naming the log
// by the log id the writer was given, to a directory that holds no segment,
// and refuses a log bound to another tenant or project, and one named by a
// log id when the writer was given none or named by none when it was given
// one.
func (l *segments) loadManifest(have found) error {
	if !have.manifest {
		return l.newManifest(have)
	}
	raw, _, err := readManifest(l.root)
	if err != nil {
		return err
	}
	m, err := decodeManifest(raw)
	if err != nil {
		return err
	}
	if err := l.opens(m); err != nil {
		return err
	}
	l.logID, l.logKind = m.logID, m.kind
	for seq := range have.sealed {
		if seq <= m.dropped || seq > m.dropped+len(m.segs) {
			return fmt.Errorf("%w: it does not name %s", ErrManifest, segmentFile(seq))
		}
	}
	l.dropped, l.segs = m.dropped, m.segs
	return nil
}

// newManifest writes the manifest of a log made now, in a directory that
// holds no segment.
func (l *segments) newManifest(have found) error {
	if have.live || len(have.sealed) > 0 {
		return fmt.Errorf("%w: the directory holds segments and no manifest names them", ErrManifest)
	}
	body, err := encodeManifest(l.cfg.Tenant, l.cfg.Project, l.cfg.LogID, l.cfg.LogKind, 0, nil)
	if err != nil {
		return err
	}
	l.logID, l.logKind = l.cfg.LogID, l.cfg.LogKind
	return l.ops.replace(l.root, ManifestName, body)
}

// opens refuses a manifest of another binding than the writer's, of the
// other version, or of another kind of record.
func (l *segments) opens(m decoded) error {
	if m.tenant != l.cfg.Tenant || m.project != l.cfg.Project {
		return fmt.Errorf("%w: it is bound to tenant %q and project %q", ErrBinding, m.tenant, m.project)
	}
	if (m.logID == "") != (l.cfg.LogID == "") {
		return fmt.Errorf("%w: a writer of a log %s opens a log %s", ErrVersion, namedBy(l.cfg.LogID), namedBy(m.logID))
	}
	if m.kind != l.cfg.LogKind {
		return fmt.Errorf("%w: a writer of a log of %q opens a log of %q", ErrLogKind, l.cfg.LogKind, m.kind)
	}
	return nil
}

// completePrunes unlinks each pruned segment a crash left after its
// tombstone, once its file is the one the tombstone names.
func (l *segments) completePrunes(have found) error {
	removed := false
	for _, s := range l.segs {
		if s.State != StatePruned || !have.sealed[s.Seq] {
			continue
		}
		if err := l.verify(Segment{Seq: s.Seq, State: StateSealed, Lines: s.Lines, Bytes: s.Bytes, First: s.First,
			Last: s.Last, File: segmentFile(s.Seq)}, nil); err != nil {
			return err
		}
		if err := l.ops.remove(l.root, segmentFile(s.Seq)); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		return l.ops.sync(l.root)
	}
	return nil
}

// completeSeal renames the live segment to the last sealed one when a crash
// left the manifest naming it and the file still live. Any other sealed
// segment without its file is refused.
func (l *segments) completeSeal(have *found) error {
	for i, s := range l.segs {
		if s.State != StateSealed || have.sealed[s.Seq] {
			continue
		}
		if i != len(l.segs)-1 || !have.live {
			return fmt.Errorf("%w: %s is named sealed and is not there", ErrManifest, s.File)
		}
		st, err := l.scanFile(LiveName, nil)
		if err != nil {
			return err
		}
		if !st.matches(s) {
			return fmt.Errorf("%w: %s is named sealed and the live segment is not what it names", ErrManifest, s.File)
		}
		if err := l.ops.rename(l.root, LiveName, s.File); err != nil {
			return err
		}
		have.live = false
		if err := l.ops.sync(l.root); err != nil {
			return err
		}
	}
	return nil
}

// verify reads a sealed segment whole and refuses it unless it holds what
// the manifest names it with, handing each line to the visitor.
func (l *segments) verify(s Segment, visit func([]byte) error) error {
	f, _, err := l.verified(s, visit)
	if err != nil {
		return err
	}
	return f.Close()
}

// verified is verify returning the file it read, still open, and its
// identity as opened. While the file is open its inode is not freed, so no
// file put at its name since can carry its number.
func (l *segments) verified(s Segment, visit func([]byte) error) (*os.File, fs.FileInfo, error) {
	f, st, info, err := l.scanHeld(s.File, visit)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", s.File, err)
	}
	if !st.matches(s) {
		return nil, nil, errors.Join(
			fmt.Errorf("%w: %s does not hold what the manifest names it with", ErrManifest, s.File), f.Close())
	}
	return f, info, nil
}

func (l *segments) scanFile(name string, visit func([]byte) error) (stats, error) {
	f, st, _, err := l.scanHeld(name, visit)
	if err != nil {
		return st, err
	}
	return st, f.Close()
}

// scanHeld scans the file at name and returns it still open, with its
// identity as opened; the caller closes it.
func (l *segments) scanHeld(name string, visit func([]byte) error) (*os.File, stats, fs.FileInfo, error) {
	f, err := openJudged(l.root, name, os.O_RDONLY)
	if err != nil {
		return nil, stats{}, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, stats{}, nil, errors.Join(err, f.Close())
	}
	st, err := scan(f, l.cfg.MaxLineBytes, visit)
	if err != nil {
		return nil, st, nil, errors.Join(err, f.Close())
	}
	return f, st, info, nil
}

// openLive opens a live segment the directory holds, through the consumer,
// which cuts what a crash left of its last line, then reads its lines.
func (l *segments) openLive(have found) error {
	if !have.live {
		return nil
	}
	if _, err := l.openLiveFile(); err != nil {
		return err
	}
	st, err := l.scanFile(LiveName, l.cfg.Visit)
	if err != nil {
		return fmt.Errorf("%s: %w", LiveName, err)
	}
	if st.tail != 0 {
		return fmt.Errorf("%w: %w: %s ends in %d bytes after its last newline once opened", ErrManifest, ErrLiveTorn, LiveName, st.tail)
	}
	l.live = st
	return nil
}

// openLiveFile opens the live segment through the consumer and refuses it,
// closed, unless the consumer locked it as Options.OpenLive says; it returns
// the bytes the file held once locked.
func (l *segments) openLiveFile() (int64, error) {
	f, err := l.cfg.OpenLive(l.root, LiveName)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", LiveName, err)
	}
	size, err := l.liveLocked()
	if err != nil {
		return 0, errors.Join(err, f.Close())
	}
	l.file = f
	return size, nil
}

// heldByWriter asks the live file's lock; a test makes it answer an error.
var heldByWriter = HeldByWriter

// liveLocked refuses a live file whose lock no writer holds, and one whose
// lock cannot be asked, and returns the bytes it holds. A lock is held by one
// open of the file, so an open of its own asks the consumer's.
func (l *segments) liveLocked() (int64, error) {
	f, err := openJudged(l.root, LiveName, os.O_RDONLY)
	if err != nil {
		return 0, fmt.Errorf("%s: asking its lock: %w", LiveName, err)
	}
	defer func() { _ = f.Close() }()
	held, err := heldByWriter(f)
	switch {
	case err != nil:
		return 0, fmt.Errorf("%s: asking its lock: %w", LiveName, err)
	case !held:
		return 0, fmt.Errorf("%w: %s", ErrLiveUnlocked, LiveName)
	}
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// retained is the bytes of every segment not pruned.
func (l *segments) retained() int64 {
	n := l.live.bytes
	for _, s := range l.segs {
		if s.State == StateSealed {
			n += s.Bytes
		}
	}
	return n
}

// liveSegment is the live segment as the manifest view shows it.
func (l *segments) liveSegment() Segment {
	s := l.live.segment(StateLive)
	s.Seq, s.File = l.dropped+len(l.segs)+1, LiveName
	return s
}

// manifest is the log now.
func (l *segments) manifest() Manifest {
	return Manifest{Tenant: l.cfg.Tenant, Project: l.cfg.Project, LogID: l.logID, LogKind: l.logKind, Dropped: l.dropped,
		Segments: slices.Clone(l.segs), Live: l.liveSegment(), Retained: l.retained()}
}

// namedBy says whether a log is named by a log id.
func namedBy(logID string) string {
	if logID == "" {
		return "named by no log id"
	}
	return "named by a log id"
}
