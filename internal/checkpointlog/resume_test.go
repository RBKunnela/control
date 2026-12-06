package checkpointlog

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/segmentlog"
)

// raisedFloor records each raise.
type raisedFloor struct{ raised []uint64 }

func (f *raisedFloor) Raise(_ context.Context, sequence uint64, _ string) error {
	f.raised = append(f.raised, sequence)
	return nil
}

// ownLogPrunedPastItsBound is plane-a's own log that met its byte bound
// after its first three checkpoints, sealing them, and then had every sealed
// segment pruned; it returns the log's directory and plane-a's first
// checkpoint.
func ownLogPrunedPastItsBound(t *testing.T) (string, []byte) {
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
	r, err := segmentlog.Inspect(recordConfig(DirOf(dir)))
	if err != nil {
		t.Fatal(err)
	}
	maxBytes = r.Manifest().Retained
	full := openAt(t, dir, planeA)
	if _, err := full.Append(t.Context(), lines[3]); !IsBudget(err) {
		t.Fatalf("an append at the byte bound = %v; want the budget refused", err)
	}
	if err := full.Close(); err != nil {
		t.Fatal(err)
	}
	maxBytes = 1 << 20
	pruneThrough(t, dir, 3)
	return dir, lines[0]
}

// TestAPlaneResumedBelowItsPruneMarkKeepsNothing: a plane's own log that met
// its byte bound, its sealed segments then pruned, holds no line; a plane
// whose floor lags going on from the floor signs a sequence the prune
// removed, which its log refuses, so the checkpoint counts as an append that
// failed, the floor stays and the integrity is unknown.
func TestAPlaneResumedBelowItsPruneMarkKeepsNothing(t *testing.T) {
	dir, firstLine := ownLogPrunedPastItsBound(t)
	own := openAt(t, dir, planeA)
	defer func() { _ = own.Close() }()
	if h, ok := own.Highest(); ok {
		t.Fatalf("the pruned log holds checkpoint %d; want none", h.Sequence)
	}
	first, err := Parse(firstLine)
	if err != nil {
		t.Fatal(err)
	}
	state, floor := checkpointer.NewIntegrity(), &raisedFloor{}
	s := checkpointer.NewSigner(checkpointer.Config{Plane: planeA.Plane, Tenant: planeA.Tenant, Project: planeA.Project,
		Key: testKey, Interval: time.Second, Now: func() time.Time { return t0.Add(time.Hour) }},
		checkpointer.Mark{Sequence: 1, Digest: first.Digest}, checkpointer.NewNotary(), own, floor, state)
	if err := s.Stop(t.Context()); !errors.Is(err, ErrOwnPruned) {
		t.Errorf("Stop = %v; want ErrOwnPruned", err)
	}
	wantNothingKept(t, s, state, floor)
	if p, err := ReadAfter(dir, 0, 10); err != nil || len(p.Lines) != 0 || p.Total != 3 {
		t.Errorf("the log after the stop: %d lines of %d, %v; want none of 3", len(p.Lines), p.Total, err)
	}
}

// wantNothingKept holds s to one append failure at sequence 1, state to
// unknown for the append alone, and floor to no raise.
func wantNothingKept(t *testing.T, s *checkpointer.Signer, state *checkpointer.Integrity, floor *raisedFloor) {
	t.Helper()
	if st, causes := state.State(); st != checkpointer.StateUnknown || len(causes) != 1 || causes[0] != checkpointer.CauseAppend {
		t.Errorf("integrity %s %v; want unknown for the append", st, causes)
	}
	if st := s.Stats(); st != (checkpointer.Stats{AppendFailures: 1, Sequence: 1}) {
		t.Errorf("stats = %+v; want one append failure, nothing kept, sequence 1", st)
	}
	if len(floor.raised) != 0 {
		t.Errorf("floor raised to %v", floor.raised)
	}
}
