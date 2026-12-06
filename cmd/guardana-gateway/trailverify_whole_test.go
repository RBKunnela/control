package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/trailfile"
)

// tvWholeCases are checkpoint exports that are not whole, which the
// verifier refuses as input, and a fork a paged export would leave out.
func tvWholeCases(t *testing.T, r1, r2 tvRequest, untouched []byte, base [][]byte) []tvCase {
	t.Helper()
	keyA := tvKeys["plane-a"]
	export := tvWhole(t, untouched, trailfile.Query{})
	whole := tvCheckpointExport(t, 0, base...)
	trailer := []byte(`{"type":"trailer","end_reached":true,"next":2}` + "\n")
	if !bytes.HasSuffix(whole, trailer) {
		t.Fatalf("the whole export does not end in %s", trailer)
	}
	record := whole[bytes.IndexByte(whole, '\n')+1:]
	record = record[:bytes.IndexByte(record, '\n')+1]
	three := tvCheckpoints(t, "plane-a", keyA, sl(r1.seal(2)), sl(r1.seal(4), r2.seal(3)), sl())
	lateFork := tvSign(t, tvCP("plane-a", tvTenant, 2, evidence.LineDigest(payloadOf(t, three[0])), r1.seal(4)), keyA)
	refused := map[string]string{}
	return []tvCase{
		tvOne("checkpoints-cut-before-trailer", "the checkpoint export cut at the line end before its trailer",
			export, bytes.TrimSuffix(whole, trailer), 2, refused),
		tvOne("checkpoints-end-not-reached", "the checkpoint export's trailer says checkpoints follow in the log",
			export, tvCheckpointExportAs(t, checkpointfile.ExportHeader{}, checkpointfile.ExportTrailer{Next: 2}, base...), 2, refused),
		tvOne("checkpoints-after-a-position", "the checkpoint export starts after position 1, holding checkpoint 2 alone",
			export, tvCheckpointExportAs(t, checkpointfile.ExportHeader{After: 1},
				checkpointfile.ExportTrailer{EndReached: true, Next: 2}, base[1]), 2, refused),
		tvOne("checkpoints-record-after-trailer", "a copy of checkpoint 1's record after the trailer",
			export, append(append([]byte{}, whole...), record...), 2, refused),
		tvOne("checkpoint-fork-after-the-last-page", "a second checkpoint 2, sealing less, after checkpoint 3: a page of "+
			"three would end before it, and the whole export reads it", export,
			tvCheckpointExport(t, 0, append(three, lateFork)...), 1, both("verified", "verified"), "fork"),
	}
}

// TestTrailVerifyTakesOnlyAWholeCheckpointExport: a checkpoint export that
// starts after a position, or whose trailer says checkpoints follow, is
// refused as input naming which, and nothing is printed as a verdict.
func TestTrailVerifyTakesOnlyAWholeCheckpointExport(t *testing.T) {
	for name, want := range map[string]string{
		"checkpoints-after-a-position":     "after",
		"checkpoints-end-not-reached":      "end_reached",
		"checkpoints-cut-before-trailer":   "cut short before its trailer",
		"checkpoints-record-after-trailer": "after the trailer",
	} {
		dir := filepath.Join(trailVerifyDir, name)
		code, stdout, stderr := trailCommand(t, "verify", "--export", filepath.Join(dir, "export-1.jsonl"),
			"--checkpoints", filepath.Join(dir, "checkpoints.jsonl"), "--plane", "plane-a="+filepath.Join(trailVerifyDir, "keys", "plane-a.pub"),
			"--tenant", "acme", "--project", "orders")
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 naming %s", name, code, stdout, stderr, want)
		}
	}
}
