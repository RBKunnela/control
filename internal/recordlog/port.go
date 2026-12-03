package recordlog

import (
	"context"
	"crypto/sha256"
	"io"
	"strconv"
	"time"

	"github.com/guardana/control/internal/brand"
)

// Kind is how a log keeps its segments. The zero Kind names none, and every
// opener refuses it.
type Kind string

// KindSegments keeps a log as a directory of segment files and a manifest
// naming each one.
const KindSegments Kind = "segments"

// Digest is the SHA-256 of one line, its newline included.
type Digest [sha256.Size]byte

// Bounds bound a log. SegmentBytes bounds a live segment before it is sealed
// and MaxBytes the bytes of every segment not pruned: both zero refuses every
// append, otherwise MaxBytes is at least twice SegmentBytes. MaxLineBytes
// bounds a line before its newline, from 1. MaxSegments is the kind's bound
// on the segments, sealed and pruned, a log names: a caller gives zero or that
// bound and cannot lower it, and a log reports it.
type Bounds struct {
	SegmentBytes, MaxBytes    int64
	MaxLineBytes, MaxSegments int
}

// Config is what a log opens with, to write or to read.
type Config struct {
	Kind Kind
	// Location is where the log is: for KindSegments, a directory.
	Location string
	// Tenant and Project bind the log: a new log records them, and an
	// existing one bound to another is refused.
	Tenant, Project string
	// LogID names a log its writer makes; empty makes one named by none. A
	// log that exists keeps its own name, and one named when LogID is
	// empty, or named by none when it is set, is refused. A reader given
	// one refuses a log named otherwise.
	LogID string
	// LogKind names the records a log a log id names holds, as its consumer
	// calls them: a writer given a LogID gives one, and one given none gives
	// none. A new log records it, and a writer or a reader given one refuses
	// a log of another kind.
	LogKind string
	// AnyKind lets a reader given neither LogID nor LogKind read a log of
	// any kind. Without it, that reader refuses a log a log id or a kind
	// names as ErrLogKind, and no writer opens with it.
	AnyKind bool
	Bounds  Bounds
	// Visit, when set, is handed every whole line the log holds at open,
	// sealed segments first and in order; an error refuses the open.
	Visit func(line []byte) error
	// Now dates seals and prunes.
	Now func() time.Time
}

// Span is one line a log wrote: its offset over the lines of the segments not
// pruned, read in order, its length, its newline included, and its digest.
type Span struct {
	Offset, Size int64
	Sum          Digest
}

// Log is the record log port: it keeps whole lines in segments. Append
// returns nil only once the lines are durable. Every method of a log that is
// closed, or that has failed, refuses.
type Log interface {
	// Append writes whole lines to the live segment, sealing it first when
	// they would take it past its byte bound, and refuses them with
	// ErrBudget when they would take the log past its own.
	Append(ctx context.Context, lines []byte) error
	// Seal seals the live segment; a live segment with no line stays.
	Seal() error
	// Prune prunes the sealed segments numbered through, and every one
	// before it, keeping what each held as its tombstone.
	Prune(through int) error
	// Locate answers what the segment SegmentKey names is now. Its zero
	// value is StateUnknown.
	Locate(key Digest) SegmentAnswer
	// Manifest is the log as it is now.
	Manifest() Manifest
	// Holds reads back each span where the log wrote it and refuses unless
	// every one holds a line of its digest. Any mismatch, and any read that
	// fails, fails the log with ErrFailed.
	Holds(ctx context.Context, spans []Span) error
	// Stats is what the log counts now.
	Stats() Stats
	Close() error
}

// Holding is whether a writer holds a log. Its zero value is HoldingUnknown,
// which is never free.
type Holding uint8

const (
	// HoldingUnknown is a holding the reader could not learn.
	HoldingUnknown Holding = iota
	// HoldingHeld is a log a writer holds.
	HoldingHeld
	// HoldingFree is a log no writer holds.
	HoldingFree
)

// String names the holding state.
func (h Holding) String() string {
	switch h {
	case HoldingHeld:
		return "held"
	case HoldingFree:
		return "free"
	default:
		return "unknown"
	}
}

// Held answers whether a writer holds the log: true when held, false when
// free, and ErrHoldingUnknown for any other state.
func (h Holding) Held() (bool, error) {
	switch h {
	case HoldingHeld:
		return true, nil
	case HoldingFree:
		return false, nil
	default:
		return false, ErrHoldingUnknown
	}
}

// Content is one segment's lines as opened, read at offsets up to its Size.
type Content interface {
	io.ReaderAt
	io.Closer
	// Size is the bytes a reader takes, those the segment held when opened.
	Size() int64
}

// Reader reads a log as it was when the reader was opened, holding no lock and
// writing nothing; a writer may seal or prune meanwhile, and an open of a
// segment that moved since is ErrMoved.
type Reader interface {
	// Manifest is the log as the reader found it.
	Manifest() Manifest
	// Locate answers for the segment SegmentKey names.
	Locate(key Digest) SegmentAnswer
	// First is the first segment not pruned: the first sealed one, or the
	// live one when every sealed one was pruned.
	First() SegmentAnswer
	// After is the segment that follows seq, sealed, pruned or live; its
	// state is StateUnknown when there is none.
	After(seq int) SegmentAnswer
	// Open opens a sealed or the live segment. One that is neither is
	// ErrPrune, and one a seal or a prune moved since is ErrMoved.
	Open(s Segment) (Content, error)
	// Holding asks now whether a writer holds the log.
	Holding() Holding
	// Stats is what the reader found. Bounds.SegmentBytes, Bounds.MaxBytes
	// and BudgetRefusals are the writer's, unknown to a reader: they hold what
	// the reader's own Config gave, zero when it gave none, never a measured
	// zero.
	Stats() Stats
}

// Stats is what a log counts: its kind, the segments sealed, pruned with a
// tombstone, and dropped with theirs, the bytes of the segments not pruned,
// its bounds, and the appends its byte bound refused.
type Stats struct {
	Kind                    Kind
	Sealed, Pruned, Dropped int
	Retained                int64
	Bounds                  Bounds
	BudgetRefusals          uint64
}

// keyPrefix starts what a segment's key is the SHA-256 of. It is the format
// name of the segments manifest, so the keys stay those cursors already name.
const keyPrefix = brand.OTelNamespace + ".segments/"

// SegmentKey is what names segment seq whose first line has the digest first
// to a reader: the SHA-256 of the segments manifest's format name, "/", seq
// in decimal, "/" and the 32 bytes of first. A segment keeps its key when it
// is sealed, and no two segments of one log have one, as no number is given
// twice.
func SegmentKey(seq int, first Digest) Digest {
	b := append(strconv.AppendInt([]byte(keyPrefix), int64(seq), 10), '/')
	return sha256.Sum256(append(b, first[:]...))
}

// LogSegmentKey is SegmentKey of a log its manifest names logID: the
// SHA-256 of the segments manifest's format name, "/", logID, "/", seq in
// decimal, "/" and the 32 bytes of first. A key of one log is never a key of
// another log named otherwise, nor of a log named by none, whose key is
// SegmentKey's.
func LogSegmentKey(logID string, seq int, first Digest) Digest {
	if logID == "" {
		return SegmentKey(seq, first)
	}
	b := append(append([]byte(keyPrefix), logID...), '/')
	b = append(strconv.AppendInt(b, int64(seq), 10), '/')
	return sha256.Sum256(append(b, first[:]...))
}
