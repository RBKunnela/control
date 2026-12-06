package main

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/policystate"
)

// TestAPlaneGoesOnFromTheHighestCheckpointItsLogHolds: a plane whose log
// ends in a lower sequence than it holds, as a restore merged out of order
// leaves it, goes on past the highest, so it signs no second checkpoint of a
// sequence it holds; its integrity stays known and its floor is raised to the
// checkpoint it signed.
func TestAPlaneGoesOnFromTheHighestCheckpointItsLogHolds(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	lines := signedCheckpoints(t, "acme", "orders", 3)
	keepPlaneLog(t, tr, lines[0], lines[2], lines[1])
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	p.checkpoints.stop()
	state, causes := p.checkpoints.integrity()
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	if state != checkpointer.StateKnown || len(causes) != 0 {
		t.Errorf("integrity after the stop: %s %v; want known", state, causes)
	}
	got := planeLog(t, tr)
	third, err := checkpointlog.Parse(lines[2])
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[3].Sequence != 4 || lastPayload(t, tr).GetPrevCheckpointDigest() != third.Digest {
		t.Fatalf("the plane's log after the stop: %+v; want a fourth after the third", got)
	}
	floor, err := policystate.ReadCheckpoint(filepath.Join(tr.dir, "cpfloor"), treeScope)
	if err != nil || floor.Serial != 4 || floor.Digest != got[3].Digest {
		t.Errorf("floor = %+v, %v; want the fourth checkpoint", floor, err)
	}
}

// TestThePlanesOwnLogRefusesAForkTheSignerHandsIt: what the signer appends
// through is the plane's own log, which refuses a second checkpoint of a
// sequence it holds rather than keep it as a fork.
func TestThePlanesOwnLogRefusesAForkTheSignerHandsIt(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	defer func() { _ = p.close() }()
	if _, err := (keptLog{p.checkpoints}).Append(t.Context(), signedCheckpoints(t, "acme", "orders", 1)[0]); err != nil {
		t.Fatal(err)
	}
	if wrote, err := (keptLog{p.checkpoints}).Append(t.Context(), forkedFirst(t)); wrote || !errors.Is(err, checkpointlog.ErrOwnFork) {
		t.Errorf("a fork through the signer's log: wrote %v, %v; want ErrOwnFork", wrote, err)
	}
}

// forkedFirst is a checkpoint of plane-a at sequence 1 issued later than
// signedCheckpoints' first.
func forkedFirst(t *testing.T) []byte {
	t.Helper()
	cp := &evidencev1alpha1.Checkpoint{PlaneId: "plane-a", TenantId: "acme", ProjectId: "orders", Sequence: 1,
		IssuedAt: timestamppb.New(time.Date(2026, time.March, 1, 13, 0, 0, 0, time.UTC))}
	line, _, err := checkpointfile.Sign(cp, testCheckpointKey)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// keepPlaneLog writes lines, in that order, to the tree's plane's own log.
func keepPlaneLog(t *testing.T, tr tree, lines ...[]byte) {
	t.Helper()
	l, err := checkpointlog.Open(checkpointlog.Config{Dir: filepath.Join(tr.dir, "spool"),
		Binding: checkpointlog.Binding{Plane: "plane-a", Tenant: "acme", Project: "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := l.Append(t.Context(), line); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}
