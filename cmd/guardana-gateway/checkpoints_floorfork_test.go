package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policystate"
)

// TestAPlaneRefusesAFloorItsLogNamesWithAnotherDigest: a log ahead of its
// floor whose line at the floor's sequence has another digest than the
// floor's leaves the plane signing nothing, its integrity unknown for the
// floor, and the floor as it was; with the floor's digest the plane goes on
// past the log's highest.
func TestAPlaneRefusesAFloorItsLogNamesWithAnotherDigest(t *testing.T) {
	lines := signedCheckpoints(t, "acme", "orders", 3)
	second, err := checkpointlog.Parse(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	other := checkpoint.Digest([]byte("another second checkpoint"))
	for name, c := range map[string]struct {
		digest string
		signs  bool
	}{
		"the floor's digest":  {second.Digest, true},
		"another digest at 2": {other, false},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			signCheckpoints(t, tr, testCheckpointKey)
			keepPlaneLog(t, tr, lines...)
			floorDir := filepath.Join(tr.dir, "cpfloor")
			if _, err := policystate.RaiseCheckpoint(t.Context(), floorDir, treeScope, 2, c.digest); err != nil {
				t.Fatal(err)
			}
			p := tr.plane(t)
			defer func() { _ = p.close() }()
			if !c.signs {
				wantFloorRefused(t, p.checkpoints, floorDir, other)
				return
			}
			requireSigning(t, p.checkpoints)
			p.checkpoints.stop()
			if got := planeLog(t, tr); len(got) != 4 || got[3].Sequence != 4 {
				t.Errorf("the plane's log after the stop: %+v; want a fourth", got)
			}
		})
	}
}

// wantFloorRefused holds c to signing nothing, its integrity unknown for the
// floor alone, and the floor in floorDir left at 2 with digest.
func wantFloorRefused(t *testing.T, c *planeCheckpoints, floorDir, digest string) {
	t.Helper()
	state, causes := c.integrity()
	if c.signer != nil || state != checkpointer.StateUnknown || !slices.Equal(causes, []checkpointer.Cause{checkpointer.CauseFloor}) {
		t.Errorf("signer %v, integrity %s %v; want nothing signed, unknown for the floor", c.signer, state, causes)
	}
	if floor, err := policystate.ReadCheckpoint(floorDir, treeScope); err != nil || floor.Serial != 2 || floor.Digest != digest {
		t.Errorf("floor = %+v, %v; want it left at 2", floor, err)
	}
}
