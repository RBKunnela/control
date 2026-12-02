package main

import (
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/recordlog"
)

// TestTrailSegmentsPrintsTheKeysItsLogLocates: every key trail segments
// prints for an observation, a findings or a trail log is one the log
// locates, at the segment and state the line names, and a log a log id names
// prints that id and the kind of its records.
func TestTrailSegmentsPrintsTheKeysItsLogLocates(t *testing.T) {
	obs := filepath.Join(t.TempDir(), "observations")
	if err := threeSegmentObservationLog(t, obs).Close(); err != nil {
		t.Fatal(err)
	}
	findings := filepath.Join(t.TempDir(), "findings")
	if err := threeSegmentFindingsLog(t, findings).Close(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{obs, findings, prunedLog(t)} {
		status, stdout, stderr := trailCommand(t, "segments", dir)
		if status != exitOK {
			t.Fatalf("trail segments %s: exit %d, %q", dir, status, stderr)
		}
		v, err := inspectAny(dir)
		if err != nil {
			t.Fatal(err)
		}
		m := v.Manifest()
		if named := "log_id=" + m.LogID + " records=" + m.LogKind; m.LogID != "" && !strings.Contains(stdout, named) {
			t.Errorf("trail segments %s printed\n%s\nwithout %q", dir, stdout, named)
		}
		keysLocated(t, v, stdout)
	}
}

// keysLocated checks each "segment=N state=S ... key=K" line of out against
// what v locates by K.
func keysLocated(t *testing.T, v recordlog.Reader, out string) {
	t.Helper()
	keys := 0
	for line := range strings.Lines(out) {
		seq, state, key := segmentFields(line)
		if key == "" || key == "none" || state == recordlog.StatePruned.String() {
			continue
		}
		keys++
		raw, err := hex.DecodeString(key)
		if err != nil || len(raw) != len(recordlog.Digest{}) {
			t.Fatalf("key %q: %v", key, err)
		}
		a := v.Locate(recordlog.Digest(raw))
		if got := a.State().String(); got != state || seq != strconv.Itoa(a.Segment().Seq) {
			t.Errorf("segment %s state %s: its key %s locates state %q, segment %d", seq, state, key, got, a.Segment().Seq)
		}
	}
	if keys == 0 {
		t.Errorf("trail segments printed no key to check:\n%s", out)
	}
}

// segmentFields is the segment, state and key a line of trail segments
// names, empty where it names none.
func segmentFields(line string) (seq, state, key string) {
	for field := range strings.FieldsSeq(line) {
		name, value, _ := strings.Cut(field, "=")
		switch name {
		case "segment":
			seq = value
		case "state":
			state = value
		case "key":
			key = value
		}
	}
	return seq, state, key
}
