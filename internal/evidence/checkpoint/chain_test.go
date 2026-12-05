package checkpoint_test

import (
	"testing"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// chainFixture is one request sealed by plane-a's checkpoints 1 to 3.
func chainFixture(t *testing.T) (*chain, []checkpoint.Envelope) {
	t.Helper()
	c := newChain(t, "req-1", "a", 3)
	return c, planeChain(t, keyA, seals(c.seal(1)), seals(c.seal(2)), seals(c.seal(3)))
}

func faultsOf(rep checkpoint.Report) map[checkpoint.FaultKind]int {
	out := map[checkpoint.FaultKind]int{}
	for _, f := range rep.Faults {
		out[f.Kind]++
	}
	return out
}

func TestAWholeChainHasNoFault(t *testing.T) {
	c, cps := chainFixture(t)
	rep := verify(t, input(c.lines, cps))
	expectNoFault(t, rep)
	expectVerdict(t, rep, "req-1", checkpoint.Verified)
}

func TestAMissingMiddleCheckpointIsAGap(t *testing.T) {
	c, cps := chainFixture(t)
	rep := verify(t, input(c.lines, []checkpoint.Envelope{cps[0], cps[2]}))
	expectFault(t, rep, checkpoint.Gap)
	if f := rep.Faults[0]; f.From != 2 || f.To != 2 || f.Plane != "plane-a" {
		t.Errorf("fault %+v, want sequence 2 of plane-a", f)
	}
}

func TestAReplayedOldCheckpointIsAReplay(t *testing.T) {
	c, cps := chainFixture(t)
	rep := verify(t, input(c.lines, append(cps, cps[0])))
	if got := faultsOf(rep); got[checkpoint.Replay] != 1 || len(rep.Faults) != 1 {
		t.Errorf("faults %+v, want one replay", rep.Faults)
	}
}

func TestTwoCheckpointsOfOneSequenceAreAFork(t *testing.T) {
	c, cps := chainFixture(t)
	other := signed(t, keyA, cp("plane-a", 2, digestOf(cps[0].Payload)))
	rep := verify(t, input(c.lines, append(cps, other)))
	expectFault(t, rep, checkpoint.Fork)
	restarted := signed(t, keyA, cp("plane-a", 1, ""))
	expectFault(t, verify(t, input(c.lines, append(cps, restarted))), checkpoint.Fork)
}

func TestASequenceBelowOneReadBeforeIsOutOfOrder(t *testing.T) {
	c, cps := chainFixture(t)
	rep := verify(t, input(c.lines, []checkpoint.Envelope{cps[0], cps[2], cps[1]}))
	if got := faultsOf(rep); got[checkpoint.OutOfOrder] != 1 || len(rep.Faults) != 1 {
		t.Errorf("faults %+v, want one out of order", rep.Faults)
	}
}

func TestAPreviousDigestThatDoesNotMatchIsAMismatch(t *testing.T) {
	c, cps := chainFixture(t)
	wrong := signed(t, keyA, cp("plane-a", 3, digestOf(cps[0].Payload), c.seal(3)))
	rep := verify(t, input(c.lines, []checkpoint.Envelope{cps[0], cps[1], wrong}))
	if got := faultsOf(rep); got[checkpoint.PrevMismatch] != 1 || len(rep.Faults) != 1 {
		t.Errorf("faults %+v, want one previous digest mismatch", rep.Faults)
	}
}

// TestAChainNotStartingAtOneHasNoStartUnlessBothHeadsWerePruned: the
// checkpoint export's head prune counts only when the evidence export says
// its head was pruned too.
func TestAChainNotStartingAtOneHasNoStartUnlessBothHeadsWerePruned(t *testing.T) {
	c, cps := chainFixture(t)
	in := input(c.lines, cps[1:])
	expectFault(t, verify(t, in), checkpoint.NoStart)
	in.HeadPruned = true
	expectFault(t, verify(t, in), checkpoint.NoStart)
	in = pruned(in)
	expectNoFault(t, verify(t, in))
	in.HeadPruned = false
	expectFault(t, verify(t, in), checkpoint.NoStart)
}

// TestAPlaneSaysItsLowestAndNewestCheckpoint: checkpoints 3 and 2, in that
// order, of a head-pruned chain.
func TestAPlaneSaysItsLowestAndNewestCheckpoint(t *testing.T) {
	c, cps := chainFixture(t)
	in := pruned(input(c.lines, []checkpoint.Envelope{cps[2], cps[1]}))
	in.HeadPruned = true
	rep := verify(t, in)
	if len(rep.Planes) != 1 || rep.Planes[0].Lowest != 2 || rep.Planes[0].Newest != 3 || rep.Planes[0].Checkpoints != 2 {
		t.Errorf("planes %+v, want lowest 2, newest 3, two checkpoints", rep.Planes)
	}
}

func TestACheckpointSignedWithAnotherKeyIsABadSignature(t *testing.T) {
	c, cps := chainFixture(t)
	forged := signed(t, keyX, cp("plane-a", 4, digestOf(cps[2].Payload)))
	rep := verify(t, input(c.lines, append(cps, forged)))
	expectFault(t, rep, checkpoint.BadSignature)

	named := forged
	named.KeyID = keyOf(keyA).ID
	expectFault(t, verify(t, input(c.lines, append(cps, named))), checkpoint.BadSignature)
}

// TestOnePlanesKeySigningAsAnotherIsABadSignature: each plane verifies under
// its own key alone.
func TestOnePlanesKeySigningAsAnotherIsABadSignature(t *testing.T) {
	c, cps := chainFixture(t)
	in := input(c.lines, append(cps, signed(t, keyA, cp("plane-b", 1, ""))))
	in.Planes["plane-b"] = keyOf(keyB)
	rep := verify(t, in)
	expectFault(t, rep, checkpoint.BadSignature)
	expectFault(t, rep, checkpoint.NoCheckpoint)
}

func TestACheckpointOfAnUnexpectedPlaneIsAFault(t *testing.T) {
	c, cps := chainFixture(t)
	rep := verify(t, input(c.lines, append(cps, signed(t, keyB, cp("plane-b", 1, "", c.seal(3))))))
	if got := faultsOf(rep); got[checkpoint.UnexpectedPlane] != 1 || len(rep.Faults) != 1 {
		t.Errorf("faults %+v, want one unexpected plane", rep.Faults)
	}
}

func TestACheckpointOfAnotherTenantOrProjectIsAFault(t *testing.T) {
	c := newChain(t, "req-1", "a", 3)
	for _, edit := range []func(*evidencev1alpha1.Checkpoint){
		func(x *evidencev1alpha1.Checkpoint) { x.TenantId = "other" },
		func(x *evidencev1alpha1.Checkpoint) { x.ProjectId = "other" },
	} {
		other := cp("plane-a", 1, "", c.seal(3))
		edit(other)
		rep := verify(t, input(c.lines, []checkpoint.Envelope{signed(t, keyA, other)}))
		expectFault(t, rep, checkpoint.OtherScope)
		expectVerdict(t, rep, "req-1", checkpoint.Unsealed)
	}
}

func TestAnExpectedPlaneWithNoCheckpointIsAFault(t *testing.T) {
	c := newChain(t, "req-1", "a", 2)
	rep := verify(t, input(c.lines, nil))
	expectFault(t, rep, checkpoint.NoCheckpoint)
	expectVerdict(t, rep, "req-1", checkpoint.Unsealed)
}

func TestAMalformedEnvelopeIsAFault(t *testing.T) {
	c, cps := chainFixture(t)
	wrongType := cps[2]
	wrongType.PayloadType = "application/vnd.agent-pause+json"
	expectFault(t, verify(t, input(c.lines, []checkpoint.Envelope{cps[0], cps[1], wrongType})), checkpoint.Malformed)
	garbled := cps[2]
	garbled.Payload = []byte(`{"planeId":"plane-a","sequence":"3","unknown":1}`)
	expectFault(t, verify(t, input(c.lines, []checkpoint.Envelope{cps[0], cps[1], garbled})), checkpoint.Malformed)
}

// TestAFaultyCheckpointSealsNothing: a checkpoint signed with another key
// seals the chain it names for no one.
func TestAFaultyCheckpointSealsNothing(t *testing.T) {
	c := newChain(t, "req-1", "a", 3)
	cps := planeChain(t, keyA, seals(c.seal(1)))
	forged := signed(t, keyX, cp("plane-a", 2, digestOf(cps[0].Payload), c.seal(3)))
	rep := verify(t, input(c.lines, append(cps, forged)))
	got := expectVerdict(t, rep, "req-1", checkpoint.Unsealed)
	if got.Sealed != 1 {
		t.Errorf("sealed %d, want 1", got.Sealed)
	}
}

func TestACleanStopWithNoSealsIsValid(t *testing.T) {
	c, cps := chainFixture(t)
	stop := signed(t, keyA, cp("plane-a", 4, digestOf(cps[2].Payload)))
	rep := verify(t, input(c.lines, append(cps, stop)))
	expectNoFault(t, rep)
	if rep.Planes[0].Newest != 4 {
		t.Errorf("newest %d, want 4", rep.Planes[0].Newest)
	}
}
