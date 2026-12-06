package checkpointlog

import (
	"bytes"
	"testing"
	"time"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/segmentlog"
)

// prunedLog is a log of five checkpoints, one per segment, whose first two
// segments were pruned.
func prunedLog(t *testing.T) (string, [][]byte) {
	t.Helper()
	was, wasMax := segmentBytes, maxBytes
	segmentBytes, maxBytes = 1, 1<<20
	t.Cleanup(func() { segmentBytes, maxBytes = was, wasMax })
	dir := spoolDir(t)
	lines := chain(t, planeA, 5)
	l := openAt(t, dir, planeA)
	appendAll(t, l, lines)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := segmentlog.Prune(DirOf(dir), 2, evidence.MaxLineBytes, func() time.Time { return t0 }); err != nil {
		t.Fatal(err)
	}
	return dir, lines
}

// TestAReadCountsThePrunedCheckpoints: a position counts every checkpoint
// the log took; one inside the pruned segments reads from the first left.
func TestAReadCountsThePrunedCheckpoints(t *testing.T) {
	dir, lines := prunedLog(t)
	for _, c := range []struct {
		after      uint64
		limit      int
		first, end int
	}{{0, 10, 2, 5}, {1, 10, 2, 5}, {2, 10, 2, 5}, {3, 1, 3, 4}, {3, 2, 3, 5}, {4, 10, 4, 5}, {5, 10, 5, 5}, {9, 10, 5, 9}} {
		p, err := ReadAfter(dir, c.after, c.limit)
		if err != nil {
			t.Fatalf("after %d: %v", c.after, err)
		}
		if p.PrunedBefore != 2 {
			t.Errorf("after %d: pruned before %d, want 2", c.after, p.PrunedBefore)
		}
		want := lines[c.first:min(c.end, len(lines))]
		if more := c.end < len(lines); len(p.Lines) != len(want) || p.Next != uint64(c.end) || p.More != more { //nolint:gosec // G115: a small test count
			t.Fatalf("after %d limit %d: %d lines next %d, want %d next %d", c.after, c.limit, len(p.Lines), p.Next, len(want), c.end)
		}
		for i := range want {
			if !bytes.Equal(p.Lines[i], want[i]) {
				t.Errorf("after %d: line %d is not checkpoint %d", c.after, i, c.first+i+1)
			}
		}
	}
}

// TestAnExportSaysHowManyCheckpointsWerePruned: the export carries each
// envelope as the log holds it, and its header the pruned count.
func TestAnExportSaysHowManyCheckpointsWerePruned(t *testing.T) {
	dir, lines := prunedLog(t)
	var out bytes.Buffer
	if next, more, err := Export(&out, dir, 0, DefaultExportLimit); err != nil || next != 5 || more {
		t.Fatalf("Export = %d %v %v", next, more, err)
	}
	h, envs, tr, err := checkpointfile.ReadExport(&out, 10)
	if err != nil {
		t.Fatal(err)
	}
	if h.PrunedBefore != 2 || h.Log != DirOf(dir) || h.After != 0 || len(envs) != 3 ||
		tr != (checkpointfile.ExportTrailer{EndReached: true, Next: 5}) {
		t.Fatalf("header %+v, %d envelopes, trailer %+v", h, len(envs), tr)
	}
	asLogged(t, envs, lines[2:])
}

func asLogged(t *testing.T, envs []checkpoint.Envelope, lines [][]byte) {
	t.Helper()
	for i, env := range envs {
		want, _ := checkpointfile.ParseEnvelope(lines[i])
		if !bytes.Equal(env.Payload, want.Payload) || !bytes.Equal(env.Sig, want.Sig) {
			t.Errorf("envelope %d is not the log's line %d", i+1, i+1)
		}
	}
}

// TestAnExportLimitIsBounded: a limit of 0 and one past the bound are
// refused, the bound itself taken.
func TestAnExportLimitIsBounded(t *testing.T) {
	dir, _ := prunedLog(t)
	for _, limit := range []int{0, MaxExportLimit + 1} {
		if _, _, err := Export(&bytes.Buffer{}, dir, 0, limit); err == nil {
			t.Errorf("a limit of %d was taken", limit)
		}
	}
	if _, _, err := Export(&bytes.Buffer{}, dir, 0, MaxExportLimit); err != nil {
		t.Errorf("the most a limit may be: %v", err)
	}
}

// TestAnExportOfALogWithNoPruneSaysNone: a log nothing was pruned from
// exports with pruned_before 0.
func TestAnExportOfALogWithNoPruneSaysNone(t *testing.T) {
	dir := spoolDir(t)
	l := openAt(t, dir, planeA)
	appendAll(t, l, chain(t, planeA, 2))
	var out bytes.Buffer
	if next, more, err := Export(&out, dir, 0, 1); err != nil || next != 1 || !more {
		t.Fatalf("Export of one of two = %d %v %v", next, more, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	h, envs, tr, err := checkpointfile.ReadExport(&out, 10)
	if err != nil || h.PrunedBefore != 0 || len(envs) != 1 || tr != (checkpointfile.ExportTrailer{Next: 1}) {
		t.Fatalf("header %+v, %d envelopes, trailer %+v, %v", h, len(envs), tr, err)
	}
}

// TestAnExportSaysWhereItStartsAndEnds: an export after a position names it
// in its header, and its trailer says whether the log's end was reached and
// the position the next export starts after.
func TestAnExportSaysWhereItStartsAndEnds(t *testing.T) {
	dir, _ := prunedLog(t)
	for _, c := range []struct {
		after uint64
		limit int
		want  checkpointfile.ExportTrailer
	}{
		{3, 1, checkpointfile.ExportTrailer{Next: 4}},
		{3, 2, checkpointfile.ExportTrailer{EndReached: true, Next: 5}},
		{0, 2, checkpointfile.ExportTrailer{Next: 4}},
		{5, 1, checkpointfile.ExportTrailer{EndReached: true, Next: 5}},
	} {
		var out bytes.Buffer
		next, more, err := Export(&out, dir, c.after, c.limit)
		if err != nil {
			t.Fatal(err)
		}
		h, _, tr, err := checkpointfile.ReadExport(&out, 10)
		if err != nil || h.After != c.after || tr != c.want || next != c.want.Next || more == c.want.EndReached {
			t.Errorf("after %d, limit %d: header %+v, trailer %+v, next %d, more %v, %v; want trailer %+v",
				c.after, c.limit, h, tr, next, more, err, c.want)
		}
	}
}
