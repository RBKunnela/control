package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// floorOf is the detector floor in the tree's state directory.
// written10 is f as the importer writes it: its members unchanged, at
// version 1.0.
func written10(f *findingv1.FindingRecord) *findingv1.FindingRecord {
	c := proto.CloneOf(f)
	c.SchemaVersion = "1.0"
	return c
}

func (tr importTree) floorOf(t *testing.T) policystate.DetectorFloor {
	t.Helper()
	f, err := policystate.ReadDetectorOf(t.Context(), tr.state)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestAnImportAppendsTheBatchThenItsReportThenRaisesTheFloors: every
// finding is in the log in batch order, then the import report naming the
// batch, its sequence, the descriptor and the time of the import; the
// floors stand at the descriptor's serial and the batch's sequence; the
// command prints the sequence and the time.
func TestAnImportAppendsTheBatchThenItsReportThenRaisesTheFloors(t *testing.T) {
	tr := newImportTree(t, nil)
	first, second := tr.heuristic("R1"), tr.heuristic("R2")
	path := tr.batch(t, 1, first, second)
	before := time.Now().UTC().Truncate(time.Second)
	code, stdout, stderr := tr.importBatch(t, path)
	if code != exitOK {
		t.Fatalf("findings import: %d %q", code, stderr)
	}
	c, err := findinglog.ReadDetectorLog(tr.findings)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Records) != 3 || !proto.Equal(c.Records[0].GetFindingRecord(), written10(first)) || !proto.Equal(c.Records[1].GetFindingRecord(), written10(second)) {
		t.Fatalf("the log holds %v", c.Records)
	}
	rep := c.Records[2].GetImportReport()
	at := rep.GetImportedAt().AsTime()
	tr.wantReport(t, rep, path, before)
	if f := tr.floorOf(t); f.Serial != 3 || f.Digest != tr.descriptorDigest || f.Sequence != 1 {
		t.Errorf("the floor = %+v", f)
	}
	for _, want := range []string{"imported batch 1 of detector acme-scan: 2 finding(s) appended", "batch_sequence: 1, the floor before 0",
		"imported_at: " + at.Format(time.RFC3339)} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout %q lacks %q", stdout, want)
		}
	}
}

// wantReport fails unless rep is the report of the first batch, the one at
// path, of two findings under the tree's descriptor, made at or after before.
func (tr importTree) wantReport(t *testing.T, rep *findingv1.ImportReport, path string, before time.Time) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	at := rep.GetImportedAt().AsTime()
	if rep.GetBatchSequence() != 1 || rep.GetFindingsWritten() != 2 || rep.GetDetectorId() != "acme-scan" || rep.GetDescriptorSerial() != 3 ||
		rep.GetDescriptorDigest() != tr.descriptorDigest || rep.GetBatchDigest() != "sha256:"+hex.EncodeToString(sum[:]) || at.Before(before) || at.After(time.Now()) {
		t.Errorf("the import report = %v", rep)
	}
}

// refusedImport runs the import of batch and fails unless it exits 1 with
// one line naming stage and cause, beside the note of the roster a signed
// layout judged with and the note of a floor behind the log, leaving the
// findings and state directories as they were.
func refusedImport(t *testing.T, tr importTree, name string, args []string, want string) {
	t.Helper()
	before := tr.snapshot(t)
	code, _, stderr := invoke(t, args...)
	var lines []string
	for line := range strings.Lines(stderr) {
		if !strings.Contains(line, ": judged with roster ") && !strings.Contains(line, ": the floor is behind the log: ") {
			lines = append(lines, line)
		}
	}
	if code != exitFail || len(lines) != 1 || !strings.Contains(lines[0], "refused "+want+", nothing written") {
		t.Errorf("%s: exit %d, %q; want 1 and one line naming %q", name, code, stderr, want)
	}
	if after := tr.snapshot(t); !maps.Equal(after, before) {
		t.Errorf("%s: the refused import changed the findings or state directory", name)
	}
}

// TestAnImportIsRefusedWholeForEachCause: each refusal of the descriptor, the
// batch, a finding of it and the log writes nothing, prints one line naming
// the stage and cause and exits 1. The accepted first batch is the control
// of each, and the second batch's acceptance at the end the control of the
// refusals before it.
func TestAnImportIsRefusedWholeForEachCause(t *testing.T) {
	tr := newImportTree(t, map[string]any{"highest_source": "FINDING_SOURCE_HEURISTIC"})
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 1, tr.heuristic("R1"))); code != exitOK {
		t.Fatalf("the first batch: %d %q", code, stderr)
	}
	stranger := seeded(0x73)
	deterministic := outsideRecord(tr.descriptorDigest, "R2", controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC, controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED)
	wrongID := tr.heuristic("R2")
	wrongID.Finding.FindingId = detector.ID("acme-scan", "acme", "orders", importRun, "R3", "1", wrongID.GetAnchor())
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"a replayed sequence":        {signedBatch(t, tr.batchBody(t, 1, []*findingv1.FindingRecord{tr.heuristic("R2")}, nil), detectorKey()), "batch replay"},
		"a lower sequence":           {signedBatch(t, tr.batchBody(t, 1, []*findingv1.FindingRecord{tr.heuristic("R1")}, nil), detectorKey()), "batch replay"},
		"another key's batch":        {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{tr.heuristic("R2")}, nil), stranger), "batch bad_signature"},
		"another project's batch":    {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{tr.heuristic("R2")}, map[string]any{"project_id": "billing"}), detectorKey()), "batch wrong_scope"},
		"another descriptor's batch": {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{tr.heuristic("R2")}, map[string]any{"descriptor_digest": importPackDigest}), detectorKey()), "batch wrong_descriptor"},
		"a class above the cap":      {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{deterministic}, nil), detectorKey()), "batch finding_refused.above_cap"},
		"a supplied id of another":   {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{wrongID}, nil), detectorKey()), "batch finding_refused.id_mismatch"},
		"a finding twice":            {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{tr.heuristic("R2"), tr.heuristic("R2")}, nil), detectorKey()), "batch finding_refused.duplicate_id"},
		"a finding the log holds":    {signedBatch(t, tr.batchBody(t, 2, []*findingv1.FindingRecord{tr.heuristic("R2"), tr.heuristic("R1")}, nil), detectorKey()), "log held"},
		"no envelope":                {[]byte("{}"), "batch malformed"},
	}
	for name, c := range cases {
		refusedImport(t, tr, name, tr.importArgs(tr.batchFile(t, "case", c.raw)), c.want)
	}
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 2, tr.heuristic("R2"))); code != exitOK {
		t.Errorf("the second batch after the refusals: %d %q", code, stderr)
	}
}

// TestADescriptorIsRefusedForEachState: an expired descriptor, signed while
// it was valid, one not yet valid, one of another project, one of another detector than the floor
// counts, one signed by a key other than the route key, one whose
// signature does not verify and one below the floor's serial each refuse
// the import naming the descriptor's state.
func TestADescriptorIsRefusedForEachState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for name, c := range map[string]struct {
		changes map[string]any
		want    string
	}{
		"expired":           {map[string]any{"not_before": now.Add(-2 * time.Hour).Format(time.RFC3339), "expires_at": now.Add(-time.Hour).Format(time.RFC3339)}, "descriptor expired"},
		"not yet valid":     {map[string]any{"not_before": now.Add(time.Hour).Format(time.RFC3339)}, "descriptor not_yet_valid"},
		"another project":   {map[string]any{"project_id": "billing"}, "descriptor wrong_scope"},
		"another detector":  {map[string]any{"detector_id": "beta-scan"}, "descriptor other_detector"},
		"below the floor":   {map[string]any{"serial": 2}, "descriptor below_floor"},
		"the floor, reused": {map[string]any{"serial": 4, "highest_source": "FINDING_SOURCE_MODEL"}, "descriptor serial_reused"},
	} {
		tr := newImportTree(t, nil)
		if name == "below the floor" || name == "the floor, reused" {
			raiseFloor(t, tr, 4)
		}
		tr.writeDoc(t, c.changes)
		signedAt := now
		if name == "expired" {
			signedAt = now.Add(-90 * time.Minute)
		}
		var stdout, stderr strings.Builder
		if code := detectorSign(detectorSignArgs{key: tr.routeKey, out: tr.descriptor}, tr.doc, signedAt, &stdout, &stderr); code != exitOK {
			t.Fatalf("%s: detector sign: %d %q", name, code, stderr.String())
		}
		tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
		refusedImport(t, tr, name, tr.importArgs(tr.batch(t, 1, tr.heuristic("R1"))), c.want)
	}
	tr := newImportTree(t, nil)
	other := filepath.Join(tr.dir, "other-key", policykey.PrivateFile)
	if err := policykey.WriteKeyPair(filepath.Dir(other), seeded(0x6f)); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := invoke(t, "detector", "sign", "--key", other, "--out", tr.descriptor, tr.doc); code != exitOK {
		t.Fatalf("detector sign: %d %q", code, stderr)
	}
	refusedImport(t, tr, "another key", tr.importArgs(tr.batch(t, 1, tr.heuristic("R1"))), "descriptor unknown_key")
	signed := func(changes map[string]any) []byte {
		tr.writeDoc(t, changes)
		if code, _, stderr := invoke(t, "detector", "sign", "--key", tr.routeKey, "--out", tr.descriptor, tr.doc); code != exitOK {
			t.Fatalf("detector sign: %d %q", code, stderr)
		}
		raw, err := os.ReadFile(tr.descriptor)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	other9 := signed(map[string]any{"serial": 9})
	good := signed(nil)
	if bytes.Equal(payloadOf(t, good), payloadOf(t, other9)) {
		t.Fatal("the two descriptors have one body")
	}
	writeFixture(t, tr.descriptor, string(bytes.Replace(good, payloadOf(t, good), payloadOf(t, other9), 1)))
	refusedImport(t, tr, "a signature over another body", tr.importArgs(tr.batch(t, 1, tr.heuristic("R1"))), "descriptor bad_signature")
	writeFixture(t, tr.descriptor, string(good))
	tr.descriptorDigest = digestOfDescriptor(t, tr.descriptor)
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 1, tr.heuristic("R1"))); code != exitOK {
		t.Errorf("the descriptor as signed, the control: %d %q", code, stderr)
	}
}

// raiseFloor raises the tree's descriptor floor to serial with a digest no
// descriptor has.
func raiseFloor(t *testing.T, tr importTree, serial int64) {
	t.Helper()
	f := tr.floorOf(t)
	f.Serial, f.Digest, f.Sequence = serial, importPackDigest, 1
	if _, err := policystate.RaiseDetector(t.Context(), tr.state, f); err != nil {
		t.Fatal(err)
	}
}

// payloadOf is the base64 payload member of the envelope raw as it is
// spelled there.
func payloadOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	const member = `"payload":"`
	i := bytes.Index(raw, []byte(member))
	if i < 0 {
		t.Fatalf("no payload member in %s", raw)
	}
	rest := raw[i+len(member):]
	return rest[:bytes.IndexByte(rest, '"')]
}

// TestAnImportHoldsABatchToItsBounds: an envelope of the bound's bytes is
// judged and one byte more is refused as over the bound; a batch of the
// most findings is imported and one more refused; the largest finding the
// record bounds allow, each byte of its strings one the line escapes in two,
// stays within a log line and is imported.
func TestAnImportHoldsABatchToItsBounds(t *testing.T) {
	tr := newImportTree(t, nil)
	atBound := tr.batchFile(t, "at-bound", bytes.Repeat([]byte{' '}, importMaxBatchBytes))
	refusedImport(t, tr, "an envelope of the bound", tr.importArgs(atBound), "batch malformed")
	over := tr.batchFile(t, "over", bytes.Repeat([]byte{' '}, importMaxBatchBytes+1))
	refusedImport(t, tr, "an envelope over the bound", tr.importArgs(over), "bound envelope_size")
	descriptor := tr.descriptor
	tr.descriptor = tr.batchFile(t, "big-descriptor", bytes.Repeat([]byte{' '}, detector.MaxDescriptorFileBytes+1))
	refusedImport(t, tr, "a descriptor over its bound", tr.importArgs(tr.batch(t, 1, tr.heuristic("R1"))), "bound envelope_size")
	tr.descriptor = descriptor

	many := func(n int, seq int64) string {
		fs := make([]*findingv1.FindingRecord, n)
		for i := range fs {
			fs[i] = tr.heuristic("R" + strconv.Itoa(i))
		}
		return tr.batch(t, seq, fs...)
	}
	refusedImport(t, tr, "one finding past the most", tr.importArgs(many(importMaxFindings+1, 1)), "bound findings")
	if code, stdout, stderr := tr.importBatch(t, many(importMaxFindings, 1)); code != exitOK || !strings.Contains(stdout, "512 finding(s) appended") {
		t.Fatalf("the most findings: %d %q %q", code, stdout, stderr)
	}

	largest := tr.heuristic("LARGEST")
	largest.Refs = nil
	for range 32 {
		largest.Refs = append(largest.Refs, &findingv1.Reference{Ref: &findingv1.Reference_Event{
			Event: &findingv1.EventRef{EventId: strings.Repeat(`"`, 128), RequestId: strings.Repeat(`"`, 128), RunId: importRun}}})
	}
	largest.Anchor = slices.Repeat([]string{strings.Repeat(`\`, 256)}, 8)
	largest.Finding.FindingId = detector.ID("acme-scan", "acme", "orders", importRun, "LARGEST", "1", largest.Anchor)
	if line, err := lineOf(largest); err != nil || len(line) > importMaxLineBytes {
		t.Fatalf("the largest finding's line: %d bytes, %v", len(line), err)
	}
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 2, largest)); code != exitOK {
		t.Errorf("the largest finding the record bounds allow: %d %q", code, stderr)
	}
}

// TestALineOverTheLogsBoundIsRefusedAsABound: a finding whose log line is of
// the bound passes and one byte more is refused as over the bound, though no
// finding an import admits comes near it.
func TestALineOverTheLogsBoundIsRefusedAsABound(t *testing.T) {
	long := func(extra int) []*findingv1.FindingRecord {
		f := finding(1, importRun, denial, confirmed)
		f.Refs = []*findingv1.Reference{{Ref: &findingv1.Reference_Event{Event: &findingv1.EventRef{EventId: "evt-1", RequestId: "req-1"}}}}
		f = padLineTo(t, f, importMaxLineBytes)
		f.GetRefs()[0].GetEvent().RequestId += strings.Repeat("q", extra)
		return []*findingv1.FindingRecord{f}
	}
	if err := linesFit(long(0)); err != nil {
		t.Errorf("a line of the bound: %v", err)
	}
	if err := linesFit(long(1)); err == nil || !strings.Contains(err.Error(), "refused bound line_size") {
		t.Errorf("a line past the bound: %v", err)
	}
}

// padLineTo adds to f references to events of the first reference's run,
// each id within the bound of an outside record's, until its log line is
// want bytes, closing the last gap with the first reference's request id,
// and returns f.
func padLineTo(t *testing.T, f *findingv1.FindingRecord, want int) *findingv1.FindingRecord {
	t.Helper()
	size := func() int {
		line, err := lineOf(f)
		if err != nil {
			t.Fatal(err)
		}
		return len(line)
	}
	add := func(n int) {
		f.Refs = append(f.Refs, &findingv1.Reference{Ref: &findingv1.Reference_Event{
			Event: &findingv1.EventRef{EventId: strings.Repeat("e", n), RunId: f.GetRefs()[0].GetEvent().GetRunId()}}})
	}
	before := size()
	add(1)
	perRef := size() - before - 1
	for want-size() > perRef+128 {
		add(128)
	}
	if gap := want - size(); gap > perRef {
		add(gap - perRef)
	}
	f.GetRefs()[0].GetEvent().RequestId += strings.Repeat("q", want-size())
	if got := size(); got != want {
		t.Fatalf("padded to %d bytes, want %d", got, want)
	}
	return f
}

// lineOf is the log line of f, its newline left out, or the error of a
// finding no log line holds.
func lineOf(f *findingv1.FindingRecord) ([]byte, error) {
	return findinglog.Line(&findingv1.Record{Record: &findingv1.Record_FindingRecord{FindingRecord: f}})
}

// stoppedBeforeRaise imports batch with the floor directory made unwritable
// once the batch is in the log, so its raise fails, and makes the directory
// writable again. It returns the import's exit status and standard error.
func (tr importTree) stoppedBeforeRaise(t *testing.T, batch string) (int, string) {
	t.Helper()
	saved := beforeFloorRaised
	t.Cleanup(func() { beforeFloorRaised = saved })
	beforeFloorRaised = func() {
		if err := os.Chmod(tr.state, 0o500); err != nil { //nolint:gosec // G302: the floor directory made unwritable, so the raise fails
			t.Error(err)
		}
	}
	code, _, stderr := tr.importBatch(t, batch)
	beforeFloorRaised = saved
	if err := os.Chmod(tr.state, 0o700); err != nil { //nolint:gosec // G302: the owner-only floor directory, back as it was made
		t.Fatal(err)
	}
	return code, stderr
}

// wantStopped stops the import of batch 1 before its raise and fails unless
// it exits 1 naming the batch, the log, the floor and the reset that raises
// it, leaving the floor where it was.
func (tr importTree) wantStopped(t *testing.T, first string) {
	t.Helper()
	code, stderr := tr.stoppedBeforeRaise(t, first)
	for _, want := range []string{"batch 1 of detector acme-scan is in the log " + tr.findings,
		"the floor " + tr.state + " still holds no descriptor serial, batch sequence 0",
		"policy state reset --kind detector --detector-id acme-scan --tenant acme --project orders --serial 3 --digest " + tr.descriptorDigest + " --sequence 1"} {
		if code != exitFail || !strings.Contains(stderr, want) {
			t.Errorf("the stopped import: %d %q, want 1 and %q", code, stderr, want)
		}
	}
	if f := tr.floorOf(t); f.Sequence != 0 {
		t.Fatalf("the floor after the stopped import = %+v", f)
	}
}

// TestAnImportStoppedBeforeItsRaiseNamesWhatHolds: an import whose floor
// raise fails leaves the batch in the log, exits 1 naming the batch, the log,
// the floor and the reset that raises it; the same batch again is a replay
// judged against the log, leaving the floor as it was; the next batch is
// imported and raises the floor.
func TestAnImportStoppedBeforeItsRaiseNamesWhatHolds(t *testing.T) {
	tr := newImportTree(t, nil)
	first := tr.batch(t, 1, tr.heuristic("R1"))
	tr.wantStopped(t, first)
	refusedImport(t, tr, "the batch again", tr.importArgs(first), "batch replay")
	c, err := findinglog.ReadDetectorLog(tr.findings)
	if err != nil || len(c.Records) != 2 {
		t.Fatalf("the log after the batch again: %d records, %v", len(c.Records), err)
	}
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 2, tr.heuristic("R2"))); code != exitOK || !strings.Contains(stderr, "the floor is behind the log") {
		t.Errorf("the next batch: %d %q", code, stderr)
	}
	if f := tr.floorOf(t); f.Sequence != 2 || f.Serial != 3 {
		t.Errorf("the floor after the next batch = %+v", f)
	}
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 3, tr.heuristic("R3"))); code != exitOK || stderr != "" {
		t.Errorf("the batch after it: %d %q", code, stderr)
	}
}

// duringRaise runs fn once, the first time an import holds its batch in its
// log and has not raised its floor, with an import waiting a moment at most
// for the floor while fn runs.
func duringRaise(t *testing.T, fn func()) {
	t.Helper()
	saved, wait := beforeFloorRaised, importWait
	t.Cleanup(func() { beforeFloorRaised, importWait = saved, wait })
	ran := false
	beforeFloorRaised = func() {
		if ran {
			return
		}
		ran = true
		importWait = 300 * time.Millisecond
		fn()
		importWait = wait
	}
}

// secondLog is the tree with a findings log of its own under the same floor.
func (tr importTree) secondLog() importTree {
	other := tr
	other.findings = filepath.Join(tr.dir, "findings-b")
	return other
}

// TestTwoLogsUnderOneFloorTakeABatchOnce: while an import holds a batch in
// its log and has not raised the floor, the same batch into a second log
// under that floor waits for the floor and writes nothing; once the first
// import is done the batch is a replay there.
func TestTwoLogsUnderOneFloorTakeABatchOnce(t *testing.T) {
	tr := newImportTree(t, nil)
	other := tr.secondLog()
	first := tr.batch(t, 1, tr.heuristic("R1"))
	var code int
	var stderr string
	duringRaise(t, func() { code, _, stderr = other.importBatch(t, first) })
	if a, _, aErr := tr.importBatch(t, first); a != exitOK {
		t.Errorf("the import into the first log: %d %q", a, aErr)
	}
	if code != exitFail || !strings.Contains(stderr, "--state "+tr.state) {
		t.Errorf("the batch into the second log while the first import held the floor: %d %q, want 1 waiting on --state", code, stderr)
	}
	refusedImport(t, other, "the batch into the second log after the first import", other.importArgs(first), "batch replay")
	if _, err := os.Lstat(other.findings); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the second log was made: %v", err)
	}
	if f := tr.floorOf(t); f.Sequence != 1 {
		t.Errorf("the floor = %+v, want batch 1", f)
	}
}

// TestTwoLogsUnderOneFloorTakeBatchesInTurn: while an import holds batch 1 in
// its log, batch 2 into a second log under the same floor waits and writes
// nothing, so batch 1's raise holds; batch 2 then goes into the second log
// and raises the floor past it.
func TestTwoLogsUnderOneFloorTakeBatchesInTurn(t *testing.T) {
	tr := newImportTree(t, nil)
	other := tr.secondLog()
	first, second := tr.batch(t, 1, tr.heuristic("R1")), tr.batch(t, 2, tr.heuristic("R2"))
	var code int
	var stderr string
	duringRaise(t, func() { code, _, stderr = other.importBatch(t, second) })
	if a, _, aErr := tr.importBatch(t, first); a != exitOK {
		t.Errorf("batch 1 into the first log: %d %q", a, aErr)
	}
	if code != exitFail || !strings.Contains(stderr, "--state "+tr.state) {
		t.Errorf("batch 2 into the second log while the first import held the floor: %d %q, want 1 waiting on --state", code, stderr)
	}
	if code, _, stderr := other.importBatch(t, second); code != exitOK {
		t.Errorf("batch 2 into the second log after the first import: %d %q", code, stderr)
	}
	if f := tr.floorOf(t); f.Sequence != 2 {
		t.Errorf("the floor = %+v, want batch 2", f)
	}
	for log, want := range map[string]int64{tr.findings: 1, other.findings: 2} {
		c, err := findinglog.ReadDetectorLog(log)
		if err != nil || len(c.Records) != 2 || c.Records[1].GetImportReport().GetBatchSequence() != want {
			t.Errorf("%s holds %v, %v; want batch %d alone", log, c.Records, err, want)
		}
	}
}

// forgeReport appends to the tree's log, as whoever writes the findings
// directory can, one finding of rule closed by an import report naming the
// descriptor serial and the batch sequence given.
func (tr importTree) forgeReport(t *testing.T, serial, sequence int64, rule string) {
	t.Helper()
	l, err := findinglog.OpenDetector(findinglog.Config{Dir: tr.findings, Tenant: "acme", Project: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	report := &findingv1.ImportReport{SchemaVersion: findinglog.SchemaVersion04, TenantId: "acme", ProjectId: "orders",
		DetectorId: "acme-scan", DescriptorDigest: tr.descriptorDigest, DescriptorSerial: serial, BatchSequence: sequence,
		BatchDigest: importPackDigest, ImportedAt: timestamppb.New(time.Now().Truncate(time.Second))}
	if _, err := l.Import(t.Context(), []*findingv1.FindingRecord{tr.heuristic(rule)}, report); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestAReportInTheLogRaisesNoFloor: a report another writer of the findings
// directory appended raises no floor and refuses no descriptor: its batch
// sequence counts as a batch the log holds, a replay of it is refused leaving
// both directories as they were, and the next batch is admitted under the
// descriptor and raises the floor to that descriptor's serial, whether the
// forged serial is far above it or below it.
func TestAReportInTheLogRaisesNoFloor(t *testing.T) {
	for name, forged := range map[string]struct{ serial, sequence int64 }{
		"a serial far above": {999999, 2},
		"a lower serial":     {2, 5},
	} {
		tr := newImportTree(t, nil)
		if code, _, stderr := tr.importBatch(t, tr.batch(t, 1, tr.heuristic("R1"))); code != exitOK {
			t.Fatalf("%s: the first batch: %d %q", name, code, stderr)
		}
		tr.forgeReport(t, forged.serial, forged.sequence, "FORGED")
		before := tr.floorOf(t)
		refusedImport(t, tr, name+": the forged sequence", tr.importArgs(tr.batch(t, forged.sequence, tr.heuristic("R2"))), "batch replay")
		stranger := signedBatch(t, tr.batchBody(t, forged.sequence+1, []*findingv1.FindingRecord{tr.heuristic("R2")}, nil), seeded(0x73))
		refusedImport(t, tr, name+": another key's batch", tr.importArgs(tr.batchFile(t, "stranger", stranger)), "batch bad_signature")
		if f := tr.floorOf(t); f != before {
			t.Errorf("%s: the floor after the refusals = %+v, want %+v", name, f, before)
		}
		next := forged.sequence + 1
		if code, _, stderr := tr.importBatch(t, tr.batch(t, next, tr.heuristic("R3"))); code != exitOK {
			t.Errorf("%s: the batch after the forged one: %d %q", name, code, stderr)
		}
		if f := tr.floorOf(t); f.Serial != 3 || f.Digest != tr.descriptorDigest || f.Sequence != next {
			t.Errorf("%s: the floor = %+v, want serial 3 and batch %d", name, f, next)
		}
	}
}

// TestTheResetAStoppedImportNamesRaisesTheFloor: the reset an import
// stopped before its raise prints, run as printed with a reason, raises the
// floor to the batch, so the batch into a second log under that floor is a
// replay.
func TestTheResetAStoppedImportNamesRaisesTheFloor(t *testing.T) {
	tr := newImportTree(t, nil)
	first := tr.batch(t, 1, tr.heuristic("R1"))
	_, stderr := tr.stoppedBeforeRaise(t, first)
	i := strings.Index(stderr, "policy state reset ")
	if i < 0 {
		t.Fatalf("the stopped import names no reset: %q", stderr)
	}
	words := strings.Fields(stderr[i:])
	for j, w := range words {
		if w == "<why>" {
			words[j] = "the raise after batch 1 failed"
		}
	}
	if code, stdout, errOut := invoke(t, words...); code != exitOK || !strings.Contains(stdout, "from: no descriptor serial, batch sequence 0\nto: serial 3 digest "+tr.descriptorDigest+", batch sequence 1\n") {
		t.Fatalf("the reset as printed: %d %q %q", code, stdout, errOut)
	}
	if f := tr.floorOf(t); f.Serial != 3 || f.Digest != tr.descriptorDigest || f.Sequence != 1 {
		t.Errorf("the floor after the reset = %+v", f)
	}
	other := tr.secondLog()
	refusedImport(t, other, "the batch into a second log after the reset", other.importArgs(first), "batch replay")
}

// TestAResetOfADetectorFloorNamesItWhole: a detector floor is reset to
// nothing with --empty and its reason recorded, after which the batch it
// counted is imported again into a new log; each reset that names the floor
// in part, names another kind's flags, gives no reason or names another scope
// is refused, leaving the floor as it was.
func TestAResetOfADetectorFloorNamesItWhole(t *testing.T) {
	tr := newImportTree(t, nil)
	first := tr.batch(t, 1, tr.heuristic("R1"))
	if code, _, stderr := tr.importBatch(t, first); code != exitOK {
		t.Fatalf("the first batch: %d %q", code, stderr)
	}
	reset := func(flags ...string) []string {
		return append(append([]string{"policy", "state", "reset", "--kind", "detector"}, flags...), tr.state)
	}
	scope := []string{"--detector-id", "acme-scan", "--tenant", "acme", "--project", "orders"}
	with := func(flags ...string) []string { return reset(append(append([]string{}, scope...), flags...)...) }
	whole := []string{"--serial", "3", "--digest", tr.descriptorDigest, "--sequence", "1"}
	floor := tr.snapshot(t)
	for name, c := range map[string]struct {
		code int
		want string
		args []string
	}{
		"no reason":          {exitUsage, "--reason is missing", with("--empty")},
		"a bundle id":        {exitUsage, "--bundle-id and --issued-at", with(append([]string{"--bundle-id", "b", "--reason", "r"}, whole...)...)},
		"an issuedAt":        {exitUsage, "--bundle-id and --issued-at", with(append([]string{"--issued-at", "2026-10-01T12:00:00Z", "--reason", "r"}, whole...)...)},
		"no project":         {exitUsage, "takes --detector-id, --tenant and --project", reset(append([]string{"--detector-id", "acme-scan", "--tenant", "acme", "--reason", "r"}, whole...)...)},
		"no sequence":        {exitUsage, "--empty, or --serial, --digest and --sequence", with("--serial", "3", "--digest", tr.descriptorDigest, "--reason", "r")},
		"empty and a value":  {exitUsage, "--empty, or --serial, --digest and --sequence", with("--empty", "--sequence", "1", "--reason", "r")},
		"empty set false":    {exitUsage, "--empty, or --serial, --digest and --sequence", with("--empty=false", "--reason", "r")},
		"neither":            {exitUsage, "--empty, or --serial, --digest and --sequence", with("--reason", "r")},
		"another project":    {exitFail, string(policystate.ErrDetectorScope), reset("--detector-id", "acme-scan", "--tenant", "acme", "--project", "billing", "--empty", "--reason", "r")},
		"an empty reason":    {exitFail, string(policystate.ErrReason), with("--empty", "--reason", "")},
		"a sequence with -1": {exitFail, string(policystate.ErrDetectorInvalid), with("--serial", "3", "--digest", tr.descriptorDigest, "--sequence", "-1", "--reason", "r")},
	} {
		code, _, stderr := invoke(t, c.args...)
		if code != c.code || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit %d, %q; want %d and %q", name, code, stderr, c.code, c.want)
		}
		if after := tr.snapshot(t); !maps.Equal(after, floor) {
			t.Errorf("%s: the refused reset changed the floor or the log", name)
		}
	}
	code, stdout, stderr := invoke(t, with("--empty", "--reason", "the log was lost")...)
	if want := "detector_id: acme-scan\ntenant: acme\nproject: orders\nfrom: serial 3 digest " + tr.descriptorDigest +
		", batch sequence 1\nto: no descriptor serial, batch sequence 0\n"; code != exitOK || stdout != want {
		t.Fatalf("the reset: %d %q %q, want %q", code, stdout, stderr, want)
	}
	raw, err := os.ReadFile(filepath.Join(tr.state, "detector.floor.json"))
	if err != nil || !strings.Contains(string(raw), `"reset_reason":"the log was lost"`) {
		t.Errorf("the floor file after the reset = %q, %v", raw, err)
	}
	if code, _, stderr := tr.secondLog().importBatch(t, first); code != exitOK {
		t.Errorf("the batch into a new log after the reset: %d %q", code, stderr)
	}
}

// TestAnImportTakesAnOutsideFindingUpToItsReferenceBound: a finding citing 32
// events, 32 observations or both, or anchored by 8 fields, is judged,
// appended and read back whole; one citing 33 or anchored by 9 is refused
// by the batch judge, writing nothing.
func TestAnImportTakesAnOutsideFindingUpToItsReferenceBound(t *testing.T) {
	tr := newImportTree(t, nil)
	cited := func(rule string, events, observations, anchors int) *findingv1.FindingRecord {
		f := tr.heuristic(rule)
		f.Refs = nil
		for i := range events {
			f.Refs = append(f.Refs, &findingv1.Reference{Ref: &findingv1.Reference_Event{
				Event: &findingv1.EventRef{EventId: "evt-" + strconv.Itoa(i), RequestId: "req-1", RunId: importRun}}})
		}
		for i := range observations {
			f.Refs = append(f.Refs, &findingv1.Reference{Ref: &findingv1.Reference_Observation{
				Observation: &findingv1.ObservationRef{SourceId: "proxy", ObservationId: fmt.Sprintf("obs-%032x", i)}}})
		}
		f.Anchor = nil
		for i := range anchors {
			f.Anchor = append(f.Anchor, "a"+strconv.Itoa(i))
		}
		f.Finding.FindingId = detector.ID("acme-scan", "acme", "orders", importRun, rule, "1", f.Anchor)
		return f
	}
	seq := int64(0)
	for _, c := range []struct {
		name                         string
		events, observations, anchor int
		refused                      bool
	}{
		{"32 events", 32, 0, 1, false}, {"33 events", 33, 0, 1, true},
		{"32 observations", 0, 32, 1, false}, {"33 observations", 0, 33, 1, true},
		{"16 events and 16 observations", 16, 16, 1, false}, {"17 events and 16 observations", 17, 16, 1, true},
		{"an anchor of 8 fields", 1, 0, 8, false}, {"an anchor of 9 fields", 1, 0, 9, true},
	} {
		seq++
		batch := tr.batch(t, seq, cited("REFS"+strconv.FormatInt(seq, 10), c.events, c.observations, c.anchor))
		if c.refused {
			refusedImport(t, tr, c.name, tr.importArgs(batch), "batch finding_refused.refused")
			seq--
			continue
		}
		if code, _, stderr := tr.importBatch(t, batch); code != exitOK {
			t.Errorf("%s: %d %q", c.name, code, stderr)
			continue
		}
		log, err := findinglog.ReadDetectorLog(tr.findings)
		if err != nil {
			t.Fatalf("%s: reading the log back: %v", c.name, err)
		}
		last := log.Records[len(log.Records)-2].GetFindingRecord()
		if len(last.GetRefs()) != c.events+c.observations || len(last.GetAnchor()) != c.anchor {
			t.Errorf("%s: the log holds %d references and %d anchor fields", c.name, len(last.GetRefs()), len(last.GetAnchor()))
		}
	}
}

// writeFloor writes body as the tree's floor file, as a writer that takes
// no lock can.
func (tr importTree) writeFloor(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(tr.state, "detector.floor.json"), []byte(body), 0o600); err != nil {
		t.Error(err)
	}
}

// TestARaiseThatFailsSaysWhatToDo: a raise that fails on I/O after the
// append names the floor as it stands and the reset that raises it from
// there; a floor another writer moved during the import, or one the raise
// cannot read as a floor, is left as that writer left it, and the import
// says to run it again, never to reset.
func TestARaiseThatFailsSaysWhatToDo(t *testing.T) {
	tr := newImportTree(t, nil)
	if code, _, stderr := tr.importBatch(t, tr.batch(t, 1, tr.heuristic("R1"))); code != exitOK {
		t.Fatalf("batch 1: %d %q", code, stderr)
	}
	code, stderr := tr.stoppedBeforeRaise(t, tr.batch(t, 2, tr.heuristic("R2")))
	for _, want := range []string{"raising the floor failed", "batch 2 of detector acme-scan is in the log " + tr.findings,
		"the floor " + tr.state + " still holds serial 3 digest " + tr.descriptorDigest + ", batch sequence 1",
		"policy state reset --kind detector --detector-id acme-scan --tenant acme --project orders --serial 3 --digest " + tr.descriptorDigest + " --sequence 2"} {
		if code != exitFail || !strings.Contains(stderr, want) {
			t.Errorf("the raise failed on I/O: %d %q, want 1 and %q", code, stderr, want)
		}
	}
	moved := `{"schema_version":"1.0","detector":"acme-scan","tenant":"acme","project":"orders","serial":3,"digest":"` + tr.descriptorDigest + `","sequence":9,"reset_reason":null,"reset_from":null}` + "\n"
	for name, c := range map[string]struct{ floor, want string }{
		"moved":      {moved, "the floor moved while the import held it"},
		"unreadable": {"{}\n", "the floor refused the raise"},
	} {
		tr := newImportTree(t, nil)
		duringRaise(t, func() { tr.writeFloor(t, c.floor) })
		code, _, stderr := tr.importBatch(t, tr.batch(t, 1, tr.heuristic("R1")))
		for _, want := range []string{c.want, "batch 1 of detector acme-scan is in the log " + tr.findings, "run the import again"} {
			if code != exitFail || !strings.Contains(stderr, want) {
				t.Errorf("%s: %d %q, want 1 and %q", name, code, stderr, want)
			}
		}
		if strings.Contains(stderr, "reset") {
			t.Errorf("%s: the import names a reset: %q", name, stderr)
		}
		if raw, err := os.ReadFile(filepath.Join(tr.state, "detector.floor.json")); err != nil || string(raw) != c.floor {
			t.Errorf("%s: the floor after the import = %q, %v; want it as the other writer left it", name, raw, err)
		}
	}
}
