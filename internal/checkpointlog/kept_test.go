package checkpointlog

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// forkOf signs a checkpoint of b at sequence 2 that follows another first
// one than chain's, so its bytes differ from chain's second.
func forkOf(t *testing.T, b Binding) []byte {
	t.Helper()
	cp := &evidencev1alpha1.Checkpoint{PlaneId: b.Plane, TenantId: b.Tenant, ProjectId: b.Project, Sequence: 2,
		PrevCheckpointDigest: checkpoint.Digest([]byte("another first checkpoint")), IssuedAt: timestamppb.New(t0.Add(time.Hour))}
	line, _, err := checkpointfile.Sign(cp, testKey)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// TestALogTellsAResendFromAFork: a line held byte for byte is a duplicate
// and not written; another line of a sequence the log holds is a fork and is
// written, so a reader of the log sees both. An open reads both kinds back,
// and a line of the same sequence of another plane is neither.
func TestALogTellsAResendFromAFork(t *testing.T) {
	collector := Binding{Tenant: planeA.Tenant, Project: planeA.Project}
	planeB := Binding{Plane: "plane-b", Tenant: planeA.Tenant, Project: planeA.Project}
	dir := spoolDir(t)
	lines := chain(t, planeA, 3)
	fork := forkOf(t, planeA)
	l := openAt(t, dir, collector)
	appendAll(t, l, lines)
	for _, c := range []struct {
		name string
		line []byte
		want Kept
	}{
		{"a resend", lines[1], KeptDuplicate},
		{"a fork of sequence 2", fork, KeptFork},
		{"the fork sent again", fork, KeptDuplicate},
		{"sequence 2 of another plane", chain(t, planeB, 2)[1], KeptNew},
	} {
		if got, err := l.Keep(t.Context(), c.line); err != nil || got != c.want {
			t.Errorf("%s: Keep = %v, %v; want %v", c.name, got, err, c.want)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	p, err := ReadAfter(dir, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Lines) != 5 || !bytes.Equal(p.Lines[3], fork) {
		t.Fatalf("the log holds %d lines, want 5 with the fork fourth", len(p.Lines))
	}
	again := openAt(t, dir, collector)
	defer func() { _ = again.Close() }()
	if got, err := again.Keep(t.Context(), fork); err != nil || got != KeptDuplicate {
		t.Errorf("the fork after an open: Keep = %v, %v; want a duplicate", got, err)
	}
	if got, err := again.Keep(t.Context(), lines[2]); err != nil || got != KeptDuplicate {
		t.Errorf("a line held before the open: Keep = %v, %v; want a duplicate", got, err)
	}
}

// TestAppendSaysWhetherItWrote: Append is Keep that reports a write, a fork
// included.
func TestAppendSaysWhetherItWrote(t *testing.T) {
	dir := spoolDir(t)
	l := openAt(t, dir, Binding{Tenant: planeA.Tenant, Project: planeA.Project})
	defer func() { _ = l.Close() }()
	lines := chain(t, planeA, 2)
	appendAll(t, l, lines)
	if wrote, err := l.Append(t.Context(), forkOf(t, planeA)); err != nil || !wrote {
		t.Errorf("a fork: wrote %v, %v", wrote, err)
	}
	if wrote, err := l.Append(t.Context(), lines[0]); err != nil || wrote {
		t.Errorf("a resend: wrote %v, %v", wrote, err)
	}
}
