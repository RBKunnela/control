package evidence_test

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/guardana/control/internal/evidence"
)

// TestCheckCanonicalTakesOnlyTheCodecsSpelling: every golden line is taken,
// and every other spelling of a golden event is refused with the refusal it
// meets, naming nothing the line holds.
func TestCheckCanonicalTakesOnlyTheCodecsSpelling(t *testing.T) {
	golden, err := os.ReadFile(goldenLines)
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range bytes.Split(bytes.TrimSuffix(golden, []byte{'\n'}), []byte{'\n'}) {
		if err := parseCanonical(raw); err != nil {
			t.Errorf("golden line %d = %v, want it taken", i+1, err)
		}
	}
	for _, c := range refusedSpellings {
		err := parseCanonical([]byte(c.line))
		if !errors.Is(err, c.want) || strings.Contains(err.Error(), "req-") || strings.Contains(err.Error(), "evt-") {
			t.Errorf("%s = %v, want %v naming nothing the line holds", c.name, err, c.want)
		}
	}
}

// parseCanonical is ParseLine's refusal of raw, or else CheckCanonical's.
func parseCanonical(raw []byte) error {
	line, err := evidence.ParseLine(raw)
	if err != nil {
		return err
	}
	return evidence.CheckCanonical(line)
}

// refusedSpellings are lines that hold a golden event but are not the codec's
// spelling of it, each with the refusal it meets: ParseLine's, or
// CheckCanonical's for a line that reads.
var refusedSpellings = []struct {
	name, line string
	want       error
}{
	{"a key twice under one name", `{"eventId":"evt-3","eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`, evidence.ErrMalformedLine},
	{"a key twice under its two names", `{"eventId":"evt-3","event_id":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`, evidence.ErrMalformedLine},
	{"an unknown member", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","zzzSecretField":"1","executionId":"exec-1"}`, evidence.ErrMalformedLine},
	{"an int64 written -0", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"currency":"EUR","max":"1000"}}],"decisionLatencyUs":"-0","decidedAt":"2026-09-11T12:00:00.123Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrNotCanonical},
	{"an int64 written 1e3", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"currency":"EUR","max":"1000"}}],"decisionLatencyUs":"1e3","decidedAt":"2026-09-11T12:00:00.123Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrNotCanonical},
	{"an int64 written 1000.0", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"currency":"EUR","max":"1000"}}],"decisionLatencyUs":1000.0,"decidedAt":"2026-09-11T12:00:00.123Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrNotCanonical},
	{"an int64 with a leading zero", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"currency":"EUR","max":"1000"}}],"decisionLatencyUs":"01000","decidedAt":"2026-09-11T12:00:00.123Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrMalformedLine},
	{"an int64 past its bound", `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456789Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","proposed":{"schemaVersion":"1.0","requestId":"req-1","occurredAt":"1969-12-31T23:59:59.120Z","principal":{"id":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c é 😀","attributes":{"a":"2","m":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c é 😀","z":"1"}},"arguments":{"canonicalHash":"sha256:0000000000000000000000000000000000000000000000000000000000000001"},"context":{"budgets":{"calls":"-9223372036854775808","tokens":"9223372036854775808","zero":"0"}}}}`, evidence.ErrMalformedLine},
	{"an ASCII digit escaped", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-\u0031"}`, evidence.ErrNotCanonical},
	{"an escape in upper-case hex", `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456789Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","proposed":{"schemaVersion":"1.0","requestId":"req-1","occurredAt":"1969-12-31T23:59:59.120Z","principal":{"id":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202E \u061c é 😀","attributes":{"a":"2","m":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c é 😀","z":"1"}},"arguments":{"canonicalHash":"sha256:0000000000000000000000000000000000000000000000000000000000000001"},"context":{"budgets":{"calls":"-9223372036854775808","tokens":"9223372036854775807","zero":"0"}}}}`, evidence.ErrNotCanonical},
	{"an emoji as an escaped surrogate pair", `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456789Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","proposed":{"schemaVersion":"1.0","requestId":"req-1","occurredAt":"1969-12-31T23:59:59.120Z","principal":{"id":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c é \ud83d\ude00","attributes":{"a":"2","m":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c é 😀","z":"1"}},"arguments":{"canonicalHash":"sha256:0000000000000000000000000000000000000000000000000000000000000001"},"context":{"budgets":{"calls":"-9223372036854775808","tokens":"9223372036854775807","zero":"0"}}}}`, evidence.ErrNotCanonical},
	{"a lone surrogate", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-\ud800"}`, evidence.ErrMalformedLine},
	{"invalid UTF-8", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-` + "\xff" + `"}`, evidence.ErrMalformedLine},
	{"a byte order mark", "\xef\xbb\xbf" + `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`, evidence.ErrMalformedLine},
	{"a fraction padded", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"currency":"EUR","max":"1000"}}],"decisionLatencyUs":"1000","decidedAt":"2026-09-11T12:00:00.123000Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrNotCanonical},
	{"a fraction of four digits", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"currency":"EUR","max":"1000"}}],"decisionLatencyUs":"1000","decidedAt":"2026-09-11T12:00:00.1230Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrNotCanonical},
	{"a leap second", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:60Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`, evidence.ErrMalformedLine},
	{"a lower-case z", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`, evidence.ErrMalformedLine},
	{"an empty string written out", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1","prevEventId":""}`, evidence.ErrNotCanonical},
	{"an enum zero by name", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1","decisionMode":"DECISION_MODE_UNSPECIFIED"}`, evidence.ErrMalformedLine},
	{"an enum by number", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":0,"executionId":"exec-1"}`, evidence.ErrNotCanonical},
	{"map keys out of order", `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","decision":{"schemaVersion":"1.0","requestId":"req-1","verdict":"VERDICT_DENY","reasonCodes":["B_CODE","A_CODE"],"obligations":[{"type":"cap_amount","params":{"max":"1000","currency":"EUR"}}],"decisionLatencyUs":"1000","decidedAt":"2026-09-11T12:00:00.123Z"},"prevEventId":"evt-1","prevEventDigest":"sha256:ab000000000000000000000000000000000000000000000000000000000000cd"}`, evidence.ErrNotCanonical},
	{"a space after a colon", `{"eventId": "evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`, evidence.ErrNotCanonical},
	{"a raw line separator", `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00.123456789Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","proposed":{"schemaVersion":"1.0","requestId":"req-1","occurredAt":"1969-12-31T23:59:59.120Z","principal":{"id":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 ` + "\u2028" + ` \u2029 \u202e \u061c é 😀","attributes":{"a":"2","m":"a<b>&c \"q\" \\ / \t \u0001 \u007f \u0085 \u2028 \u2029 \u202e \u061c é 😀","z":"1"}},"arguments":{"canonicalHash":"sha256:0000000000000000000000000000000000000000000000000000000000000001"},"context":{"budgets":{"calls":"-9223372036854775808","tokens":"9223372036854775807","zero":"0"}}}}`, evidence.ErrMalformedLine},
	{"a null", `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":null}`, evidence.ErrMalformedLine},
	{"padded to just under the bound", startedLine[:len(startedLine)-1] + strings.Repeat(" ", evidence.MaxLineBytes-len(startedLine)-1) + "}", evidence.ErrNotCanonical},
}

// startedLine is the golden ACTION_STARTED line.
const startedLine = `{"eventId":"evt-3","kind":"EVENT_KIND_ACTION_STARTED","requestId":"req-1","runId":"run-1","projectId":"proj-1","tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","enforcementMode":"ENFORCEMENT_MODE_ENFORCE","executionId":"exec-1"}`
