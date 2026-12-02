package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/segmentlog"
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

// TestTrailSegmentsQuotesTheLogIDAndKind: a manifest's log id and kind may
// hold spaces and equals signs, so they are printed quoted, as the tenant and
// project are, and forge no field of the first line.
func TestTrailSegmentsQuotesTheLogIDAndKind(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "observations")
	l := threeSegmentObservationLog(t, dir)
	id := l.Manifest().LogID
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, segmentlog.ManifestName)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	m := string(raw)
	named := `"log_id":"` + id + `","kind":"observations",`
	if !strings.Contains(m, named) {
		t.Fatalf("the manifest is not the one this test edits: %s", m)
	}
	m = strings.Replace(m, named, `"log_id":"x segment=7 state=sealed key=forged","kind":"y state=live",`, 1)
	if err := os.WriteFile(path, []byte(m), 0o600); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := trailCommand(t, "segments", dir)
	if status != exitOK {
		t.Fatalf("trail segments: exit %d, %q", status, stderr)
	}
	first, _, _ := strings.Cut(stdout, "\n")
	if !strings.HasSuffix(first, ` log_id="x segment=7 state=sealed key=forged" records="y state=live"`) {
		t.Errorf("trail segments printed the first line\n%s\nwithout the log id and kind quoted", first)
	}
	for field := range strings.FieldsSeq(regexp.MustCompile(`"[^"]*"`).ReplaceAllString(first, `""`)) {
		if name, _, _ := strings.Cut(field, "="); name == "segment" || name == "state" || name == "key" {
			t.Errorf("the first line %s carries a forged field %s", first, field)
		}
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
