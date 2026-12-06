package checkpointlog

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
)

// prunableLog is a collector's log of plane-a's first three checkpoints and
// plane-b's first, one segment each, in the order A1 B1 A2 A3.
func prunableLog(t *testing.T) (string, [][]byte, [][]byte) {
	t.Helper()
	was, wasMax := segmentBytes, maxBytes
	segmentBytes, maxBytes = 1, 1<<20
	t.Cleanup(func() { segmentBytes, maxBytes = was, wasMax })
	dir := spoolDir(t)
	a, b := chain(t, planeA, 3), chain(t, planeB, 2)
	l := openAt(t, dir, collectorOf(planeA))
	appendAll(t, l, [][]byte{a[0], b[0], a[1], a[2]})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, a, b
}

var planeB = Binding{Plane: "plane-b", Tenant: planeA.Tenant, Project: planeA.Project}

func collectorOf(b Binding) Binding { return Binding{Tenant: b.Tenant, Project: b.Project} }

func pruneThrough(t *testing.T, dir string, through int) {
	t.Helper()
	if _, err := PruneDir(DirOf(dir), through, func() time.Time { return t0 }); err != nil {
		t.Fatalf("PruneDir through %d: %v", through, err)
	}
}

// TestAPrunedCheckpointSentAgainIsNotWrittenAgain: once a prune removed a
// plane's checkpoints, one at or below the highest it removed is answered
// as pruned and not written, a fork of one included; one held is still a
// duplicate, and one past the mark, or of a plane whose mark is lower, is
// written. The mark survives an open and a later prune raises it.
func TestAPrunedCheckpointSentAgainIsNotWrittenAgain(t *testing.T) {
	dir, a, b := prunableLog(t)
	pruneThrough(t, dir, 2)
	l := openAt(t, dir, collectorOf(planeA))
	for _, c := range []struct {
		name string
		line []byte
		want Kept
	}{
		{"plane-a's pruned first", a[0], KeptPruned},
		{"a fork of plane-a's pruned first", forkFirst(t, planeA), KeptPruned},
		{"plane-b's pruned first", b[0], KeptPruned},
		{"plane-a's held second", a[1], KeptDuplicate},
		{"plane-b's second, past its mark", b[1], KeptNew},
	} {
		if got, err := l.Keep(t.Context(), c.line); err != nil || got != c.want {
			t.Errorf("%s: Keep = %v, %v; want %v", c.name, got, err, c.want)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadAfter(dir, 0, 10); err != nil || len(p.Lines) != 3 || !bytes.Equal(p.Lines[2], b[1]) {
		t.Fatalf("the log holds %d lines after the resends, %v; want plane-a's two held and plane-b's second", len(p.Lines), err)
	}
	info, err := os.Lstat(filepath.Join(DirOf(dir), segmentlog.SideFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the prune record: %v, %v; want a file of mode 0600", info, err)
	}
	pruneThrough(t, dir, 3)
	again := openAt(t, dir, collectorOf(planeA))
	defer func() { _ = again.Close() }()
	if got, err := again.Keep(t.Context(), a[1]); err != nil || got != KeptPruned {
		t.Errorf("plane-a's second after the next prune: Keep = %v, %v; want pruned", got, err)
	}
}

// forkFirst is a first checkpoint of b with other bytes than chain's.
func forkFirst(t *testing.T, b Binding) []byte {
	t.Helper()
	cp := &evidencev1alpha1.Checkpoint{PlaneId: b.Plane, TenantId: b.Tenant, ProjectId: b.Project, Sequence: 1,
		IssuedAt: timestamppb.New(t0.Add(time.Hour))}
	line, _, err := checkpointfile.Sign(cp, testKey)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// TestAPruneRecordThatCannotBeReadRefusesTheOpen: a prune record that is not
// the one a prune writes refuses the open, so no resend is taken against a
// mark that cannot be read.
func TestAPruneRecordThatCannotBeReadRefusesTheOpen(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":         "{",
		"another member":   `{"planes":{"plane-a":1},"more":1}` + "\n",
		"a negative mark":  `{"planes":{"plane-a":-1}}` + "\n",
		"two objects":      `{"planes":{}}{"planes":{}}` + "\n",
		"no planes member": "{}\n",
	} {
		dir, _, _ := prunableLog(t)
		if err := os.WriteFile(filepath.Join(DirOf(dir), segmentlog.SideFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if l, err := Open(Config{Dir: dir, Binding: collectorOf(planeA)}); err == nil {
			_ = l.Close()
			t.Errorf("%s: the log opened", name)
		}
	}
}

// TestARefusedPruneLeavesThePruneRecordAsItWas: a prune a writer holding the
// log refuses puts the record back, so a line still held is never taken for
// a pruned one by a later open.
func TestARefusedPruneLeavesThePruneRecordAsItWas(t *testing.T) {
	dir, _, _ := prunableLog(t)
	pruneThrough(t, dir, 1)
	side := filepath.Join(DirOf(dir), segmentlog.SideFile)
	before, err := os.ReadFile(side) //nolint:gosec // G304: a test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	holder := openAt(t, dir, collectorOf(planeA))
	if _, err := PruneDir(DirOf(dir), 3, func() time.Time { return t0 }); err == nil {
		t.Fatal("a prune under a writer holding the log was taken")
	}
	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(side); err != nil || !bytes.Equal(after, before) { //nolint:gosec // G304: a test's own temporary file
		t.Errorf("the prune record after a refused prune = %q, %v; want %q", after, err, before)
	}
	again := openAt(t, dir, collectorOf(planeA))
	defer func() { _ = again.Close() }()
	if got, err := again.Keep(t.Context(), forkOf(t, planeA)); err != nil || got != KeptFork {
		t.Errorf("a fork of plane-a's held second: Keep = %v, %v; want a fork", got, err)
	}
}

// TestAForkOfAHeldSequenceUnderThePruneRecordIsKept: a prune record raised
// over lines the log still holds, as a crash before the prune leaves it,
// hides no fork of them; a resend of one is still a duplicate.
func TestAForkOfAHeldSequenceUnderThePruneRecordIsKept(t *testing.T) {
	dir, a, _ := prunableLog(t)
	if err := writePruned(DirOf(dir), map[string]uint64{planeA.Plane: 3}); err != nil {
		t.Fatal(err)
	}
	l := openAt(t, dir, collectorOf(planeA))
	defer func() { _ = l.Close() }()
	for name, c := range map[string]struct {
		line []byte
		want Kept
	}{
		"a resend of plane-a's first": {a[0], KeptDuplicate},
		"a fork of plane-a's first":   {forkFirst(t, planeA), KeptFork},
	} {
		if got, err := l.Keep(t.Context(), c.line); err != nil || got != c.want {
			t.Errorf("%s: %v, %v; want %v", name, got, err, c.want)
		}
	}
}

// TestAPruneThatTookASegmentSealedAfterTheRaiseIsAnError: a segment a writer
// seals between the raise of the prune record and the prune is pruned
// unread, so PruneDir reports it, and the record names only the sequences of
// the segments it read.
func TestAPruneThatTookASegmentSealedAfterTheRaiseIsAnError(t *testing.T) {
	dir, _, b := prunableLog(t)
	was := pruneRaised
	t.Cleanup(func() { pruneRaised = was })
	pruneRaised = func(string) {
		l := openAt(t, dir, collectorOf(planeA))
		appendAll(t, l, [][]byte{b[1]})
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	p, err := PruneDir(DirOf(dir), 4, func() time.Time { return t0 })
	if err == nil || !strings.Contains(err.Error(), "segment 4 was sealed after the prune record was raised") {
		t.Fatalf("PruneDir = %v; want segment 4 named as pruned unread", err)
	}
	if n := len(p.After.Segments); n != 4 || p.After.Segments[3].State != recordlog.StatePruned {
		t.Errorf("the prune left %+v; want four segments, the fourth pruned", p.After.Segments)
	}
	marks, err := readPruned(DirOf(dir))
	if err != nil || !maps.Equal(marks, map[string]uint64{planeA.Plane: 2, planeB.Plane: 1}) {
		t.Errorf("the prune record = %v, %v; want plane-a 2 and plane-b 1, of the segments read", marks, err)
	}
}
