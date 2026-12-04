package evidence_test

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
)

// goldenLines is the file holding the bytes EncodeJSONL writes for
// goldenEvents, one line each.
var goldenLines = filepath.Join("..", "..", "testdata", "evidence", "lines.jsonl")

// goldenEvents are events whose JSON turns on each choice a spelling makes:
// member names and order, enums, 64-bit integers at their bounds, map key
// order, timestamps at every fraction length and before 1970, every rune the
// line escapes and the ones it leaves raw, and an event with nothing set.
func goldenEvents() []*controlv1.Event {
	at := time.Date(2026, time.September, 11, 12, 0, 0, 123456789, time.UTC)
	text := "a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c \u00e9 \U0001F600"
	head := func(id string, kind controlv1.EventKind, occurred time.Time) *controlv1.Event {
		return &controlv1.Event{
			EventId: id, Kind: kind, RequestId: "req-1", RunId: "run-1", ProjectId: "proj-1", TenantId: "tenant-1",
			OccurredAt: timestamppb.New(occurred), SchemaVersion: "1.0",
			EnforcementMode: controlv1.EnforcementMode_ENFORCEMENT_MODE_ENFORCE,
		}
	}
	proposed := head("evt-1", controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED, at)
	proposed.Payload = &controlv1.Event_Proposed{Proposed: &controlv1.ActionEnvelope{
		SchemaVersion: "1.0", RequestId: "req-1",
		Principal:  &controlv1.Principal{Id: text, Attributes: map[string]string{"z": "1", "a": "2", "m": text}},
		Context:    &controlv1.RunContext{Budgets: map[string]int64{"tokens": math.MaxInt64, "calls": math.MinInt64, "zero": 0}},
		Arguments:  &controlv1.Arguments{CanonicalHash: "sha256:0000000000000000000000000000000000000000000000000000000000000001"},
		OccurredAt: timestamppb.New(time.Date(1969, time.December, 31, 23, 59, 59, 120000000, time.UTC)),
	}}
	decided := head("evt-2", controlv1.EventKind_EVENT_KIND_POLICY_DECIDED, at.Truncate(time.Microsecond))
	decided.PrevEventId = "evt-1"
	decided.PrevEventDigest = "sha256:ab000000000000000000000000000000000000000000000000000000000000cd"
	decided.Payload = &controlv1.Event_Decision{Decision: &controlv1.Decision{
		SchemaVersion: "1.0", RequestId: "req-1", Verdict: controlv1.Verdict_VERDICT_DENY,
		ReasonCodes: []string{"B_CODE", "A_CODE"}, DecisionLatencyUs: 1000,
		Obligations: []*controlv1.Obligation{{Type: "cap_amount", Params: map[string]string{"max": "1000", "currency": "EUR"}}},
		DecidedAt:   timestamppb.New(at.Truncate(time.Millisecond)),
	}}
	started := head("evt-3", controlv1.EventKind_EVENT_KIND_ACTION_STARTED, at.Truncate(time.Second))
	started.ExecutionId = "exec-1"
	completed := head("evt-4", controlv1.EventKind_EVENT_KIND_ACTION_COMPLETED, at)
	completed.Payload = &controlv1.Event_Result{Result: &controlv1.ActionResult{
		SchemaVersion: "1.0", Status: controlv1.ResultStatus_RESULT_STATUS_SUCCESS,
		StartedAt: timestamppb.New(time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)),
	}}
	return []*controlv1.Event{proposed, decided, started, completed, {}}
}

// TestTheCodecWritesTheGoldenLines: the bytes EncodeJSONL writes for the
// golden events are the ones the file holds, so a change of the protobuf
// library or the toolchain that spells an event otherwise fails here, and
// each line reads back as its event and as the codec's own spelling.
func TestTheCodecWritesTheGoldenLines(t *testing.T) {
	golden, err := os.ReadFile(goldenLines) //nolint:gosec // G304: a fixed path under the repository's testdata
	if err != nil {
		t.Fatal(err)
	}
	events := goldenEvents()
	var got bytes.Buffer
	if err := evidence.EncodeJSONL(&got, events); err != nil {
		t.Fatal(err)
	}
	gotLines := bytes.SplitAfter(got.Bytes(), []byte{'\n'})
	wantLines := bytes.SplitAfter(golden, []byte{'\n'})
	if len(gotLines) != len(wantLines) {
		t.Fatalf("the codec wrote %d lines, the golden holds %d", len(gotLines), len(wantLines))
	}
	for i := range gotLines {
		if !bytes.Equal(gotLines[i], wantLines[i]) {
			t.Errorf("line %d:\n got %q\nwant %q", i+1, gotLines[i], wantLines[i])
		}
	}
	for i, raw := range bytes.Split(bytes.TrimSuffix(golden, []byte{'\n'}), []byte{'\n'}) {
		line, err := evidence.ParseLine(raw)
		if err != nil {
			t.Errorf("golden line %d: ParseLine = %v", i+1, err)
			continue
		}
		if !proto.Equal(line.Event(), events[i]) {
			t.Errorf("golden line %d reads as %v, want %v", i+1, line.Event(), events[i])
		}
		if err := evidence.CheckCanonical(line); err != nil {
			t.Errorf("golden line %d: CheckCanonical = %v", i+1, err)
		}
	}
}
