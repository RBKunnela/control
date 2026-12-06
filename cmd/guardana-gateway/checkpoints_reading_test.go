package main

import (
	"maps"
	"testing"

	"github.com/guardana/control/internal/checkpointer"
)

// TestTheCheckpointReadingSaysWhetherThePlaneSigns: a plane that signs reads
// signing and 0 under every cause; one cause set reads not signing and 1
// under that cause alone; a key the plane cannot read reads not signing and
// 1 under the key's cause; no key reads nothing.
func TestTheCheckpointReadingSaysWhetherThePlaneSigns(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	if r := p.checkpoints.reading(); !r.Signing || !maps.Equal(r.Unknown, causesAt(nil)) {
		t.Errorf("a plane that signs reads signing %v, unknown %v; want signing and 0 under every cause", r.Signing, r.Unknown)
	}
	p.checkpoints.state.Set(checkpointer.CauseStalled)
	if r := p.checkpoints.reading(); r.Signing || !maps.Equal(r.Unknown, causesAt([]checkpointer.Cause{checkpointer.CauseStalled})) {
		t.Errorf("a plane with a stalled export reads signing %v, unknown %v", r.Signing, r.Unknown)
	}
	p.checkpoints.stop()
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	keyGroupMayRead(t, tr)
	unread := tr.plane(t)
	defer func() { _ = unread.close() }()
	if r := unread.checkpoints.reading(); r.Signing || !maps.Equal(r.Unknown, causesAt([]checkpointer.Cause{checkpointer.CauseKey})) {
		t.Errorf("a plane whose key it cannot read reads signing %v, unknown %v", r.Signing, r.Unknown)
	}
	off := newTree(t).plane(t)
	defer func() { _ = off.close() }()
	if r := off.checkpoints.reading(); r.Signing || r.Unknown != nil {
		t.Errorf("a plane with no key reads %+v", r)
	}
}

// causesAt is every cause at 0, but those in set at 1.
func causesAt(set []checkpointer.Cause) map[checkpointer.Cause]uint64 {
	out := map[checkpointer.Cause]uint64{}
	for _, c := range checkpointer.Causes() {
		out[c] = 0
	}
	for _, c := range set {
		out[c] = 1
	}
	return out
}
