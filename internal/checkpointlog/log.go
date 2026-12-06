package checkpointlog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// NestedDir is the log's directory inside the spool's or the trail's, which
// their own readers pass over.
const NestedDir = segmentlog.NestedDir

// LogKind names the records a checkpoint log holds in its manifest, so a
// reader of another kind refuses one.
const LogKind = segmentlog.CheckpointKind

// The log's byte bounds. Past MaxBytes an append is refused with
// recordlog.ErrBudget until an operator prunes sealed segments.
const (
	SegmentBytes int64 = 8 << 20
	MaxBytes     int64 = 512 << 20
)

// segmentBytes and maxBytes are the bounds a log opens with; a test lowers
// them.
var segmentBytes, maxBytes = SegmentBytes, MaxBytes

// Config is what a checkpoint log opens with.
type Config struct {
	// Dir is the spool's or the trail's directory; the log is NestedDir in it.
	Dir     string
	Binding Binding
	// Now dates seals; nil is the system clock.
	Now func() time.Time
}

// Log is a writer of a checkpoint log, held until Close.
type Log struct {
	mu    sync.Mutex
	rl    recordlog.Log
	bound Binding
	// held names the envelope of every line of the segments not pruned, so
	// one sent again, in any spelling, is not written twice.
	held map[envelopeID]struct{}
	// sequences is every plane and sequence those lines are of, with the
	// digest of the first line of each, so a line of one with another
	// envelope is told as a fork.
	sequences map[place]string
	// pruned is the prune record: the highest sequence of each plane a prune
	// removed.
	pruned  map[string]uint64
	highest Entry
	hasAny  bool
	closed  bool
}

// place is one checkpoint of one plane.
type place struct {
	plane    string
	sequence uint64
}

// DirOf is the log's directory beside the spool or trail in dir.
func DirOf(dir string) string { return filepath.Join(dir, NestedDir) }

// Open opens the log in cfg.Dir, making it when absent. Every line of every
// segment not pruned is read, and the open is refused when one is not an
// envelope Parse reads or is of another binding than cfg's.
func Open(cfg Config) (*Log, error) {
	if cfg.Binding.Tenant == "" || cfg.Binding.Project == "" {
		return nil, fmt.Errorf("%w: a checkpoint log is bound to a tenant and a project", ErrBinding)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	id, err := newLogID()
	if err != nil {
		return nil, err
	}
	l := &Log{bound: cfg.Binding, held: map[envelopeID]struct{}{}, sequences: map[place]string{}}
	number := 0
	rc := recordConfig(DirOf(cfg.Dir))
	rc.Tenant, rc.Project, rc.LogID, rc.Now = cfg.Binding.Tenant, cfg.Binding.Project, id, now
	rc.Bounds.SegmentBytes, rc.Bounds.MaxBytes = segmentBytes, maxBytes
	rc.Visit = func(raw []byte) error {
		number++
		line := raw[:len(raw)-1]
		e, id, err := parse(line)
		if err == nil && l.bound.refuses(e) {
			err = ErrBinding
		}
		if err != nil {
			return fmt.Errorf("line %d: %w", number, err)
		}
		l.keep(id, e)
		return nil
	}
	rl, err := segmentlog.Open(rc, segmentlog.Options{OpenLive: openLive})
	if err != nil {
		return nil, err
	}
	if l.pruned, err = readPruned(DirOf(cfg.Dir)); err != nil {
		return nil, errors.Join(err, rl.Close())
	}
	l.rl = rl
	return l, nil
}

// recordConfig is the log in dir as its readers and its writer open it.
func recordConfig(dir string) recordlog.Config {
	return recordlog.Config{Kind: recordlog.KindSegments, Location: dir, LogKind: LogKind,
		Bounds: recordlog.Bounds{MaxLineBytes: evidence.MaxLineBytes}}
}

func newLogID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("drawing the log id: %w", err)
	}
	return "log-" + hex.EncodeToString(b[:]), nil
}

func (l *Log) keep(id envelopeID, e Entry) {
	l.held[id] = struct{}{}
	if _, ok := l.sequences[place{e.Plane, e.Sequence}]; !ok {
		l.sequences[place{e.Plane, e.Sequence}] = e.Digest
	}
	if !l.hasAny || e.Sequence > l.highest.Sequence {
		l.highest, l.hasAny = e, true
	}
}

// Kept says what Keep did with a line.
type Kept int

const (
	// KeptNew is a line written.
	KeptNew Kept = iota + 1
	// KeptDuplicate is a line whose envelope the log holds, in this spelling
	// or another, not written again.
	KeptDuplicate
	// KeptFork is a line written whose plane and sequence a line the log
	// holds has, with another envelope: a reader of the log sees both.
	KeptFork
	// KeptPruned is a line of a plane and sequence at or below the highest
	// one a prune removed of that plane, not written.
	KeptPruned
)

// Append is Keep that reports whether the line was written.
func (l *Log) Append(ctx context.Context, line []byte) (wrote bool, err error) {
	k, err := l.Keep(ctx, line)
	return err == nil && (k == KeptNew || k == KeptFork), err
}

// Keep writes line, an envelope without its line end, and returns once it
// is durable. A line whose envelope the log holds is not written again. A
// line Parse refuses is ErrLine, one of another binding ErrBinding, a fork
// in a plane's own log ErrOwnFork, which a plane signing again over a
// sequence it holds would write, and a sequence a prune removed from a
// plane's own log ErrOwnPruned, which a plane signing again over one it
// pruned would write; nothing is written for any of them. A collector's log
// answers that last line KeptPruned.
func (l *Log) Keep(ctx context.Context, line []byte) (Kept, error) {
	e, id, err := parse(line)
	if err != nil {
		return 0, err
	}
	if l.bound.refuses(e) {
		return 0, ErrBinding
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, ErrClosed
	}
	if _, ok := l.held[id]; ok {
		return KeptDuplicate, nil
	}
	kept, err := l.judge(e)
	if err != nil || kept == KeptPruned {
		return kept, err
	}
	buf := make([]byte, 0, len(line)+1)
	buf = append(append(buf, line...), '\n')
	if err := l.rl.Append(ctx, buf); err != nil {
		return 0, err
	}
	l.keep(id, e)
	return kept, nil
}

// judge says whether e, whose envelope the log does not hold, is new, a
// fork or pruned, refusing a fork and a pruned sequence in a plane's own log.
func (l *Log) judge(e Entry) (Kept, error) {
	own := l.bound.Plane != ""
	if _, ok := l.sequences[place{e.Plane, e.Sequence}]; ok {
		if own {
			return 0, ErrOwnFork
		}
		return KeptFork, nil
	}
	if top, ok := l.pruned[e.Plane]; ok && e.Sequence <= top {
		if own {
			return 0, fmt.Errorf("%w: checkpoint %d, and the prune record holds %d", ErrOwnPruned, e.Sequence, top)
		}
		return KeptPruned, nil
	}
	return KeptNew, nil
}

// Highest is the checkpoint of the highest sequence the log holds, read at
// open or appended since, the first of two that share it; false when it
// holds none.
func (l *Log) Highest() (Entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.highest, l.hasAny
}

// DigestAt is the digest of plane's checkpoint sequence the log holds, read
// at open or appended since, the first of two that share it; false when it
// holds none.
func (l *Log) DigestAt(plane string, sequence uint64) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d, ok := l.sequences[place{plane, sequence}]
	return d, ok
}

// Manifest is the log as it is now.
func (l *Log) Manifest() recordlog.Manifest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rl.Manifest()
}

// Close releases the log. A second Close does nothing.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.rl.Close()
}

// IsBudget reports whether err is an append the log's byte bound refused.
func IsBudget(err error) bool { return errors.Is(err, recordlog.ErrBudget) }
