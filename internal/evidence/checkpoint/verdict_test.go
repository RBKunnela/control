package checkpoint_test

import (
	"testing"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

func seals(s ...*evidencev1alpha1.Seal) []*evidencev1alpha1.Seal { return s }

func TestAnUntouchedSealedTrailIsVerified(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(c.seal(2)), seals(c.seal(4)))))
	got := expectVerdict(t, rep, "req-1", checkpoint.Verified)
	if got.Sealed != 4 || got.Tail != 0 {
		t.Errorf("sealed %d tail %d, want 4 and 0", got.Sealed, got.Tail)
	}
	expectNoFault(t, rep)
	if len(rep.Planes) != 1 || rep.Planes[0].Newest != 2 || rep.Planes[0].Faults != 0 || !rep.Planes[0].IssuedAt.Equal(t0.Add(2*60e9)) {
		t.Errorf("planes %+v, want plane-a at 2, issued two minutes in", rep.Planes)
	}
}

func TestAnEventAlteredWithoutItsLinksIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	c.events[1].RunId = "run-2"
	c.rewrite(t, 1)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(c.seal(4)))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

func TestAnEventAlteredWithItsLinksRecomputedIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	sealed := c.seal(4)
	c.events[1].RunId = "run-2"
	c.relink(t, 1)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(sealed))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

// TestTheSealedLastLineAlteredIsAltered: no line links to the last, so only
// the line at the seal's count can show it changed.
func TestTheSealedLastLineAlteredIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	sealed := c.seal(4)
	c.events[3].RunId = "run-2"
	c.rewrite(t, 3)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(sealed))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

// TestAnEmptyLinkAfterAFilledOneIsAltered: with no seal to walk, the line
// rule alone finds it.
func TestAnEmptyLinkAfterAFilledOneIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 3)
	c.events[2].PrevEventDigest = ""
	c.rewrite(t, 2)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals())))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

// TestAnEmptyLinkInASealedChainIsAltered: a seal walking back meets an empty
// link before the chain's start.
func TestAnEmptyLinkInASealedChainIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	c.events[2].PrevEventDigest, c.events[2].PrevEventId = "", ""
	c.lines[2] = encodeLine(t, c.events[2])
	c.relink(t, 3)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(c.seal(4)))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

func TestACountTheLinesDoNotReachIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	lying := c.seal(4)
	lying.EventCount = 5
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(lying))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
	short := c.seal(4)
	short.EventCount = 3
	rep = verify(t, input(c.lines, planeChain(t, keyA, seals(short))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

func TestATruncatedTrailIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 5)
	rep := verify(t, input(c.lines[:3], planeChain(t, keyA, seals(c.seal(5)))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
}

func TestADeletedRequestIsTruncated(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 3)
	rep := verify(t, input(d.lines, planeChain(t, keyA, seals(c.seal(3), d.seal(3)))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
	expectVerdict(t, rep, "req-2", checkpoint.Verified)
}

func TestAMiddleEventDeletedIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 5)
	rep := verify(t, input(cat(c.lines[:2], c.lines[3:]), planeChain(t, keyA, seals(c.seal(5)))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
}

// TestEventsAreOrderedByLinkNotByPlace: two lines swapped in the file read
// as before; swapped with their links recomputed, the seal no longer holds.
func TestEventsAreOrderedByLinkNotByPlace(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	cps := planeChain(t, keyA, seals(c.seal(4)))
	moved := [][]byte{c.lines[0], c.lines[2], c.lines[1], c.lines[3]}
	expectVerdict(t, verify(t, input(moved, cps)), "req-1", checkpoint.Verified)

	c.events[1], c.events[2] = c.events[2], c.events[1]
	c.events[1].PrevEventId, c.events[2].PrevEventId = c.events[0].GetEventId(), c.events[1].GetEventId()
	c.events[3].PrevEventId = c.events[2].GetEventId()
	c.relink(t, 1)
	expectVerdict(t, verify(t, input(c.lines, cps)), "req-1", checkpoint.Altered)
}

func TestARequestReusedHasTwoChainsBothVerified(t *testing.T) {
	first, second := newChain(t, "req-1", "a", 3), newChain(t, "req-1", "b", 4)
	rep := verify(t, input(cat(first.lines, second.lines), planeChain(t, keyA, seals(first.seal(3)), seals(second.seal(4)))))
	got := expectVerdict(t, rep, "req-1", checkpoint.Verified)
	if got.Sealed != 7 {
		t.Errorf("sealed %d, want 7", got.Sealed)
	}
}

func TestEventsAfterTheNewestCheckpointAreUnsealed(t *testing.T) {
	c := newChain(t, "req-1", "a", 5)
	rep := verify(t, input(c.lines, planeChain(t, keyA, seals(c.seal(3)))))
	got := expectVerdict(t, rep, "req-1", checkpoint.Unsealed)
	if got.Sealed != 3 || got.Tail != 2 {
		t.Errorf("sealed %d tail %d, want 3 and 2", got.Sealed, got.Tail)
	}
}

func TestARequestNoCheckpointNamesIsUnsealed(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2)
	rep := verify(t, input(cat(c.lines, d.lines), planeChain(t, keyA, seals(c.seal(3)))))
	got := expectVerdict(t, rep, "req-2", checkpoint.Unsealed)
	if got.Sealed != 0 || got.Tail != 2 {
		t.Errorf("sealed %d tail %d, want 0 and 2", got.Sealed, got.Tail)
	}
}

// TestAnotherPlanesChainIsNeverCounted: plane B's chain under the same
// request id is sealed by no expected plane.
func TestAnotherPlanesChainIsNeverCounted(t *testing.T) {
	a, b := newChain(t, "req-1", "a", 3), newChain(t, "req-1", "b", 3)
	rep := verify(t, input(cat(a.lines, b.lines), planeChain(t, keyA, seals(a.seal(3)))))
	got := expectVerdict(t, rep, "req-1", checkpoint.Unsealed)
	if got.Sealed != 3 || got.Tail != 3 {
		t.Errorf("sealed %d tail %d, want 3 and 3", got.Sealed, got.Tail)
	}
}

func TestAnEventIDTwoLinesCarryIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 3)
	c.events[2].RunId = "run-2"
	twin := encodeLine(t, c.events[2])
	rep := verify(t, input(append(c.lines, twin), planeChain(t, keyA, seals(c.seal(3)))))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)
}

func TestALinkIntoAnotherRequestIsAltered(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 2), newChain(t, "req-2", "b", 2)
	d.events[1].PrevEventId = ""
	d.events[1].PrevEventDigest = digestOf(c.lines[1])
	d.lines[1] = encodeLine(t, d.events[1])
	rep := verify(t, input(cat(c.lines, d.lines), planeChain(t, keyA, seals(c.seal(2)))))
	expectVerdict(t, rep, "req-2", checkpoint.Altered)
}

// TestAForkBeforeAnAbsentSealedLineIsAltered: the sealed last line is gone,
// so the walk runs forward from the chain start; a second line linking to
// the same predecessor turns what would read truncated into altered.
func TestAForkBeforeAnAbsentSealedLineIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	cps := planeChain(t, keyA, seals(c.seal(4)))
	expectVerdict(t, verify(t, input(c.lines[:3], cps)), "req-1", checkpoint.Truncated)

	f := newChain(t, "req-1", "f", 2)
	f.events[1].PrevEventId, f.events[1].PrevEventDigest = c.events[0].GetEventId(), digestOf(c.lines[0])
	forged := encodeLine(t, f.events[1])
	expectVerdict(t, verify(t, input(append(c.lines[:3:3], forged), cps)), "req-1", checkpoint.Altered)
}

// TestASuccessorNamedByIDWithoutItsLinkIsAltered: the forward walk finds no
// line linking to the start, yet a line names the start as its predecessor.
func TestASuccessorNamedByIDWithoutItsLinkIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 3)
	cps := planeChain(t, keyA, seals(c.seal(3)))
	c.events[1].PrevEventDigest = ""
	c.rewrite(t, 1)
	expectVerdict(t, verify(t, input(c.lines[:2], cps)), "req-1", checkpoint.Altered)
}

// TestAForkOfLinesNamingNoPredecessorIsAltered: both lines after the start
// link to it but name no predecessor id, so only the second child tells the
// fork from a deletion.
func TestAForkOfLinesNamingNoPredecessorIsAltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 3)
	cps := planeChain(t, keyA, seals(c.seal(3)))
	c.events[1].PrevEventId = ""
	c.rewrite(t, 1)
	expectVerdict(t, verify(t, input(c.lines[:2], cps)), "req-1", checkpoint.Truncated)

	f := newChain(t, "req-1", "f", 2)
	f.events[1].PrevEventId, f.events[1].PrevEventDigest = "", digestOf(c.lines[0])
	forged := encodeLine(t, f.events[1])
	expectVerdict(t, verify(t, input(append(c.lines[:2:2], forged), cps)), "req-1", checkpoint.Altered)
}
