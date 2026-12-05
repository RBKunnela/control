package checkpoint_test

import (
	"testing"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// TestAMiddleDeletionWithTheSealedLineMovedFirstIsTruncated: the deleted
// event follows present, sealed lines in link order, wherever the file puts
// them.
func TestAMiddleDeletionWithTheSealedLineMovedFirstIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	for name, cps := range map[string][]checkpoint.Envelope{
		"two seals": planeChain(t, keyA, seals(c.seal(2)), seals(c.seal(4))),
		"one seal":  planeChain(t, keyA, seals(c.seal(4))),
	} {
		for _, order := range [][][]byte{{c.lines[0], c.lines[1], c.lines[3]}, {c.lines[3], c.lines[0], c.lines[1]}} {
			got := expectVerdict(t, verify(t, pruned(input(order, cps))), "req-1", checkpoint.Truncated)
			if name == "two seals" && got.Sealed != 3 {
				t.Errorf("%s: sealed %d, want 3", name, got.Sealed)
			}
		}
	}
}

// TestAGapAboveTheLowestPlacedLineIsTruncated: the start is gone too, so
// only the lowest line placed may follow a pruned prefix; the deletion above
// it is missing whichever line the file puts first.
func TestAGapAboveTheLowestPlacedLineIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	cps := planeChain(t, keyA, seals(c.seal(2)), seals(c.seal(4)))
	expectVerdict(t, verify(t, pruned(input(c.lines[1:], cps))), "req-1", checkpoint.Pruned)
	for _, order := range [][][]byte{{c.lines[1], c.lines[3]}, {c.lines[3], c.lines[1]}} {
		expectVerdict(t, verify(t, pruned(input(order, cps))), "req-1", checkpoint.Truncated)
	}
}

// TestATailDeletedAfterAPrunedHeadIsTruncated: the head is pruned, and the
// newest seal names a last line past every present one.
func TestATailDeletedAfterAPrunedHeadIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 6)
	cps := planeChain(t, keyA, seals(c.seal(2)), seals(c.seal(5)), seals(c.seal(6)))
	expectVerdict(t, verify(t, pruned(input(c.lines[2:], cps))), "req-1", checkpoint.Pruned)
	expectVerdict(t, verify(t, pruned(input(c.lines[2:5], cps))), "req-1", checkpoint.Truncated)
}

// TestAHeadDeletedAfterTheLowestCoveringCheckpointIsTruncated: checkpoint 1
// seals req-q, present, so req-r's events sealed by checkpoint 2 were
// written after a present line and no prune took them.
func TestAHeadDeletedAfterTheLowestCoveringCheckpointIsTruncated(t *testing.T) {
	q, r := newChain(t, "req-q", "q", 2), newChain(t, "req-r", "r", 6)
	cps := planeChain(t, keyA, seals(q.seal(2)), seals(r.seal(2)), seals(r.seal(6)))
	expectVerdict(t, verify(t, pruned(input(cat(q.lines, r.lines), cps))), "req-r", checkpoint.Verified)
	rep := verify(t, pruned(input(cat(q.lines, r.lines[5:]), cps)))
	expectVerdict(t, rep, "req-r", checkpoint.Truncated)
	expectVerdict(t, rep, "req-q", checkpoint.Verified)
	expectVerdict(t, verify(t, pruned(input(q.lines, cps))), "req-r", checkpoint.Truncated)
}

// TestAChainFirstSealedAfterTheLowestCoveringCheckpointIsTruncated: no seal
// counts fewer events than req-r's first present line, but req-r was first
// sealed by checkpoint 2, after checkpoint 1 sealed a present line. Sealed
// by checkpoint 1 beside that line, its head may have been pruned.
func TestAChainFirstSealedAfterTheLowestCoveringCheckpointIsTruncated(t *testing.T) {
	q, r := newChain(t, "req-q", "q", 2), newChain(t, "req-r", "r", 6)
	later := planeChain(t, keyA, seals(q.seal(2)), seals(r.seal(6)))
	expectVerdict(t, verify(t, pruned(input(cat(q.lines, r.lines[5:]), later))), "req-r", checkpoint.Truncated)
	together := planeChain(t, keyA, seals(q.seal(2), r.seal(6)))
	expectVerdict(t, verify(t, pruned(input(cat(q.lines, r.lines[5:]), together))), "req-r", checkpoint.Pruned)
}

// TestASealCountingTheFirstPresentLineCoversIt: checkpoint 1's seal of
// req-r counts exactly to its first present line, so checkpoint 1 is the
// lowest covering one and req-g, sealed there and gone, was deleted.
func TestASealCountingTheFirstPresentLineCoversIt(t *testing.T) {
	r, g := newChain(t, "req-r", "r", 6), newChain(t, "req-g", "g", 3)
	rep := verify(t, pruned(input(r.lines[3:], planeChain(t, keyA, seals(g.seal(3), r.seal(4)), seals(r.seal(6))))))
	expectVerdict(t, rep, "req-g", checkpoint.Truncated)
	expectVerdict(t, rep, "req-r", checkpoint.Pruned)
	rep = verify(t, pruned(input(r.lines[4:], planeChain(t, keyA, seals(g.seal(3), r.seal(4)), seals(r.seal(6))))))
	expectVerdict(t, rep, "req-g", checkpoint.Pruned)
}

// TestAHeadNoSealPlacesIsTruncated: nothing dates the events missing before
// a line no seal places, so no prune explains them.
func TestAHeadNoSealPlacesIsTruncated(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 6), newChain(t, "req-2", "b", 2)
	rep := verify(t, pruned(input(cat(d.lines, c.lines[3:]), planeChain(t, keyA, seals(d.seal(2))))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
	expectVerdict(t, rep, "req-2", checkpoint.Verified)
}

// TestAForkIsAlteredWithEveryLineSealed: a second line naming the sealed
// first line, by id and by link.
func TestAForkIsAlteredWithEveryLineSealed(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	cps := planeChain(t, keyA, seals(c.seal(4)))
	f := newChain(t, "req-1", "f", 2)
	f.events[1].PrevEventId, f.events[1].PrevEventDigest = c.events[0].GetEventId(), digestOf(c.lines[0])
	rep := verify(t, input(cat(c.lines, [][]byte{encodeLine(t, f.events[1])}), cps))
	got := expectVerdict(t, rep, "req-1", checkpoint.Altered)
	if got.Sealed != 4 || got.Tail != 1 {
		t.Errorf("sealed %d tail %d, want 4 and 1", got.Sealed, got.Tail)
	}
}

// TestTheForwardWalkRunsOnce: one chain sealed at every count, its second
// half gone. Each seal past the present lines asks the forward walk for its
// count; walking again from the start each time takes steps quadratic in
// the chain.
func TestTheForwardWalkRunsOnce(t *testing.T) {
	const n = 200
	c := newChain(t, "req-1", "a", n)
	lists := make([][]*evidencev1alpha1.Seal, n)
	for i := range n {
		lists[i] = seals(c.seal(i + 1))
	}
	rep, steps, err := checkpoint.VerifySteps(input(c.lines[:n/2], planeChain(t, keyA, lists...)))
	if err != nil {
		t.Fatal(err)
	}
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
	if steps > 2*n {
		t.Errorf("%d steps for a chain of %d events, want at most %d", steps, n, 2*n)
	}
}
