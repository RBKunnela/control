//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestTrailCommandsTellALogOfAnotherKind: an observation or a findings log is
// refused to trail export, exit 2 with nothing written, and to trail, exit 1,
// as a log of another kind, while trail segments, which takes a log of every
// kind, lists its segments.
func TestTrailCommandsTellALogOfAnotherKind(t *testing.T) {
	logs := map[string]string{}
	obs := filepath.Join(t.TempDir(), "observations")
	if err := threeSegmentObservationLog(t, obs).Close(); err != nil {
		t.Fatal(err)
	}
	logs["observation"] = obs
	findings := filepath.Join(t.TempDir(), "findings")
	if err := threeSegmentFindingsLog(t, findings).Close(); err != nil {
		t.Fatal(err)
	}
	logs["findings"] = findings
	for kind, dir := range logs {
		trailsRefuseTheKind(t, kind, dir)
		status, stdout, stderr := trailCommand(t, "segments", dir)
		if status != exitOK || !strings.Contains(stdout, "segment=2 state=sealed") || !strings.Contains(stdout, "segment=3 state=live") {
			t.Errorf("trail segments of a %s log: exit %d, stdout %q, stderr %q; want its segments", kind, status, stdout, stderr)
		}
	}
}

// trailsRefuseTheKind checks that trail export and trail refuse the log of
// kind in dir as a log of another kind.
func trailsRefuseTheKind(t *testing.T, kind, dir string) {
	t.Helper()
	const refused = "another kind of record"
	status, stdout, stderr := trailCommand(t, "export", dir)
	if status != exitUsage || stdout != "" || !strings.Contains(stderr, refused) {
		t.Errorf("trail export of a %s log: exit %d, stdout %q, stderr %q; want 2 naming another kind", kind, status, stdout, stderr)
	}
	status, stdout, stderr = trailCommand(t, dir)
	if status != exitFail || stdout != "" || !strings.Contains(stderr, refused) {
		t.Errorf("trail of a %s log: exit %d, stdout %q, stderr %q; want 1 naming another kind", kind, status, stdout, stderr)
	}
}
