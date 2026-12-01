package recordlog

import "time"

// State is what a segment is.
type State uint8

const (
	// StateUnknown is a segment the log does not name, or names more than
	// once. It is the zero value.
	StateUnknown State = iota
	// StateLive is the segment appends go to.
	StateLive
	// StateSealed is a segment no append changes.
	StateSealed
	// StatePruned is a sealed segment an operator removed; its tombstone
	// keeps what it held.
	StatePruned
)

// String names the state as a manifest spells it.
func (s State) String() string {
	switch s {
	case StateLive:
		return "live"
	case StateSealed:
		return "sealed"
	case StatePruned:
		return "pruned"
	default:
		return "unknown"
	}
}

// Segment is what a log knows of one segment.
type Segment struct {
	// Seq numbers the segment from 1, in the order it was sealed, and is
	// never given again.
	Seq   int
	State State
	// Lines and Bytes are its whole lines and their bytes; First and Last the
	// digests of its first and last line.
	Lines, Bytes int64
	First, Last  Digest
	// SealedAt and PrunedAt date the seal and the prune; the live segment
	// has neither.
	SealedAt, PrunedAt time.Time
	// File is the name the kind keeps the segment under, empty once pruned.
	File string
}

// Manifest is a log at one moment.
type Manifest struct {
	Tenant, Project string
	// LogID is the name the log was made with, empty for one named by none,
	// and LogKind the records it was made to hold, empty when LogID is.
	LogID, LogKind string
	// Dropped is how many of the first segments were pruned and their
	// tombstones dropped, to keep the log within its MaxSegments; Segments
	// are the sealed and pruned segments after them, by Seq. Live is the live
	// segment, with no line when Live.Lines is 0.
	Dropped  int
	Segments []Segment
	Live     Segment
	// Retained is the bytes of every segment not pruned, the live one's whole
	// lines included.
	Retained int64
	// Tail is the bytes after the live segment's last newline when a reader
	// read it; a writer cuts them when it opens, so its own Tail is 0.
	Tail int64
}

// Counts is how many of the segments m names are sealed and how many pruned
// with a tombstone.
func (m Manifest) Counts() (sealed, pruned int) {
	for _, s := range m.Segments {
		switch s.State {
		case StateSealed:
			sealed++
		case StatePruned:
			pruned++
		}
	}
	return sealed, pruned
}

// SegmentAnswer is what a locate found. Its zero value is StateUnknown.
type SegmentAnswer struct {
	state State
	cause string
	seg   Segment
}

// Found is the answer naming s, of s's state.
func Found(s Segment) SegmentAnswer { return SegmentAnswer{state: s.State, seg: s} }

// NotFound is an answer of StateUnknown, saying why.
func NotFound(cause string) SegmentAnswer { return SegmentAnswer{cause: cause} }

// State is the segment's state, StateUnknown when no segment the log names
// has the key.
func (a SegmentAnswer) State() State { return a.state }

// Cause says why the answer is StateUnknown.
func (a SegmentAnswer) Cause() string {
	if a.state == StateUnknown && a.cause == "" {
		return "nothing was located"
	}
	return a.cause
}

// Segment is what the log knows of the segment, for an answer that is not
// StateUnknown.
func (a SegmentAnswer) Segment() Segment {
	if a.state == StateUnknown {
		return Segment{}
	}
	return a.seg
}
