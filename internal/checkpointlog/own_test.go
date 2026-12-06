package checkpointlog

import (
	"errors"
	"testing"
)

// TestAPlaneLogRefusesAForkOfItsOwn: a plane's own log refuses a checkpoint
// of a sequence it holds with another envelope and writes nothing; a
// collector's log keeps the same line as a fork.
func TestAPlaneLogRefusesAForkOfItsOwn(t *testing.T) {
	lines := chain(t, planeA, 2)
	own := openAt(t, spoolDir(t), planeA)
	defer func() { _ = own.Close() }()
	appendAll(t, own, lines)
	if got, err := own.Keep(t.Context(), forkOf(t, planeA)); !errors.Is(err, ErrOwnFork) {
		t.Errorf("a fork in the plane's own log: Keep = %v, %v; want ErrOwnFork", got, err)
	}
	if wrote, err := own.Append(t.Context(), forkOf(t, planeA)); wrote || !errors.Is(err, ErrOwnFork) {
		t.Errorf("a fork in the plane's own log: Append = %v, %v; want ErrOwnFork", wrote, err)
	}
	if got := own.Manifest().Live.Lines; got != 2 {
		t.Errorf("the plane's log holds %d lines after a refused fork, want 2", got)
	}
	collector := openAt(t, spoolDir(t), collectorOf(planeA))
	defer func() { _ = collector.Close() }()
	appendAll(t, collector, lines)
	if got, err := collector.Keep(t.Context(), forkOf(t, planeA)); err != nil || got != KeptFork {
		t.Errorf("a fork in a collector's log: Keep = %v, %v; want a fork", got, err)
	}
}

// TestHighestIsTheHighestSequenceHeld: a log whose last line is not its
// highest sequence names the highest, when written and after an open.
func TestHighestIsTheHighestSequenceHeld(t *testing.T) {
	dir := spoolDir(t)
	lines := chain(t, planeA, 3)
	l := openAt(t, dir, planeA)
	if _, ok := l.Highest(); ok {
		t.Fatal("a new log names a highest checkpoint")
	}
	appendAll(t, l, [][]byte{lines[0], lines[2], lines[1]})
	want, err := Parse(lines[2])
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := l.Highest(); !ok || got != want {
		t.Errorf("Highest = %+v, %v; want sequence 3 %+v", got, ok, want)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	again := openAt(t, dir, planeA)
	defer func() { _ = again.Close() }()
	if got, ok := again.Highest(); !ok || got != want {
		t.Errorf("Highest after an open = %+v, %v; want sequence 3 %+v", got, ok, want)
	}
}

// ownPrunedLog is plane-a's own log of its first three checkpoints, one
// segment each, its sealed segments pruned; it returns the log's directory
// and plane-a's first four checkpoints.
func ownPrunedLog(t *testing.T) (string, [][]byte) {
	t.Helper()
	was, wasMax := segmentBytes, maxBytes
	segmentBytes, maxBytes = 1, 1<<20
	t.Cleanup(func() { segmentBytes, maxBytes = was, wasMax })
	dir := spoolDir(t)
	lines := chain(t, planeA, 4)
	l := openAt(t, dir, planeA)
	appendAll(t, l, lines[:3])
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	pruneThrough(t, dir, 2)
	return dir, lines
}

// TestAPlaneLogRefusesItsOwnSequenceBelowItsPruneMark: a plane's own log
// refuses a checkpoint of a sequence at or below the highest a prune removed
// of it, which only a plane signing again over what it signed hands it, and
// writes nothing; one it holds is still a duplicate, one past the mark is
// written, and a collector's log answers the same line as pruned.
func TestAPlaneLogRefusesItsOwnSequenceBelowItsPruneMark(t *testing.T) {
	dir, lines := ownPrunedLog(t)
	own := openAt(t, dir, planeA)
	for name, line := range map[string][]byte{"its pruned first": lines[0], "a fork of its pruned first": forkFirst(t, planeA),
		"its pruned second": lines[1]} {
		wantOwnPruned(t, own, name, line)
	}
	if got := own.Manifest().Live.Lines; got != 1 {
		t.Errorf("the plane's log holds %d live lines after the refusals, want 1", got)
	}
	if got, err := own.Keep(t.Context(), lines[2]); err != nil || got != KeptDuplicate {
		t.Errorf("its held third: Keep = %v, %v; want a duplicate", got, err)
	}
	if got, err := own.Keep(t.Context(), lines[3]); err != nil || got != KeptNew {
		t.Errorf("its fourth, past the mark: Keep = %v, %v; want written", got, err)
	}
	if err := own.Close(); err != nil {
		t.Fatal(err)
	}
	collector := openAt(t, dir, collectorOf(planeA))
	defer func() { _ = collector.Close() }()
	if got, err := collector.Keep(t.Context(), lines[0]); err != nil || got != KeptPruned {
		t.Errorf("a collector's log: Keep = %v, %v; want pruned", got, err)
	}
}

// TestALogNamesTheDigestItHoldsAtASequence: DigestAt answers a sequence of a
// plane the log holds with its line's digest, the first of a fork's, read at
// open or appended since, and nothing for a sequence or a plane it does not
// hold.
func TestALogNamesTheDigestItHoldsAtASequence(t *testing.T) {
	dir := spoolDir(t)
	lines := chain(t, planeA, 2)
	second, err := Parse(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	l := openAt(t, dir, collectorOf(planeA))
	appendAll(t, l, lines)
	appendAll(t, l, [][]byte{forkOf(t, planeA)})
	if d, ok := l.DigestAt(planeA.Plane, 2); !ok || d != second.Digest {
		t.Errorf("appended: DigestAt 2 = %q, %v; want %q", d, ok, second.Digest)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	again := openAt(t, dir, collectorOf(planeA))
	defer func() { _ = again.Close() }()
	if d, ok := again.DigestAt(planeA.Plane, 2); !ok || d != second.Digest {
		t.Errorf("after an open: DigestAt 2 = %q, %v; want %q", d, ok, second.Digest)
	}
	if d, ok := again.DigestAt(planeA.Plane, 3); ok {
		t.Errorf("a sequence not held: DigestAt 3 = %q", d)
	}
	if d, ok := again.DigestAt(planeB.Plane, 1); ok {
		t.Errorf("a plane not held: DigestAt = %q", d)
	}
}

// wantOwnPruned holds Keep and Append of line in own to ErrOwnPruned.
func wantOwnPruned(t *testing.T, own *Log, name string, line []byte) {
	t.Helper()
	if got, err := own.Keep(t.Context(), line); !errors.Is(err, ErrOwnPruned) {
		t.Errorf("%s: Keep = %v, %v; want ErrOwnPruned", name, got, err)
	}
	if wrote, err := own.Append(t.Context(), line); wrote || !errors.Is(err, ErrOwnPruned) {
		t.Errorf("%s: Append = %v, %v; want ErrOwnPruned", name, wrote, err)
	}
}
