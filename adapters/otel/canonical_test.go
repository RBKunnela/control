package otel_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/adapters/otel"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/trailfile"
)

// canonicalDecided is a POLICY_DECIDED line as the codec writes it, spelled
// here rather than produced by the encoder under test: an enum by its name, a
// 64-bit integer as a decimal string and a time in UTC.
const canonicalDecided = `{"eventId":"evt-2","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-1","projectId":"proj-1",` +
	`"tenantId":"tenant-1","occurredAt":"2026-09-11T12:00:00Z","schemaVersion":"1.0","decision":{"decisionLatencyUs":"1000"}}`

// otherSpellings are lines that read as an event and are not the bytes the
// plane writes for it, each with the canonical line it misspells.
var otherSpellings = map[string]struct{ line, of string }{
	"proto field names": {strings.Replace(strings.Replace(bodyLine, `"eventId"`, `"event_id"`, 1), `"requestId"`, `"request_id"`, 1), bodyLine},
	"a numeric enum":    {strings.Replace(bodyLine, `"EVENT_KIND_ACTION_PROPOSED"`, `1`, 1), bodyLine},
	"an exponent in an int64": {strings.Replace(canonicalDecided, `"decisionLatencyUs":"1000"`, `"decisionLatencyUs":1e3`, 1),
		canonicalDecided},
	"an int64 as a number": {strings.Replace(canonicalDecided, `"decisionLatencyUs":"1000"`, `"decisionLatencyUs":1000`, 1),
		canonicalDecided},
	"an offset timestamp": {strings.Replace(canonicalDecided, `"2026-09-11T12:00:00Z"`, `"2026-09-11T13:00:00+01:00"`, 1),
		canonicalDecided},
	"an escaped ASCII letter": {strings.Replace(bodyLine, `"req-1"`, `"req-`+esc("0031")+`"`, 1), bodyLine},
	"an escaped slash":        {strings.Replace(bodyLine, `"proj-1"`, `"proj`+`\/`+`1"`, 1), bodyLine},
	"a trailing space":        {bodyLine + " ", bodyLine},
	"a leading tab":           {"\t" + bodyLine, bodyLine},
	"members reordered":       {`{"kind":"EVENT_KIND_ACTION_PROPOSED","eventId":"evt-1"` + strings.TrimPrefix(bodyLine, `{"eventId":"evt-1","kind":"EVENT_KIND_ACTION_PROPOSED"`), bodyLine},
}

// contentOf are the values the lines above carry; a refusal names none of
// them.
var contentOf = []string{"evt-", "req-", "proj", "tenant-1", "1000", "1e3", "2026-09-11", "EVENT_KIND", "event_id", "request_id"}

// TestTheCollectorKeepsOnlyThePlanesSpelling: a body whose bytes are not the
// ones the plane writes for the event it reads as is refused, naming nothing
// the line holds, and the plane's own spelling is kept byte for byte.
func TestTheCollectorKeepsOnlyThePlanesSpelling(t *testing.T) {
	for name, c := range otherSpellings {
		if c.line == c.of {
			t.Fatalf("%s: the change did not apply", name)
		}
		lines, err := otel.ReadRequest([]byte(requestWithBody(strconv.Quote(c.line))))
		if !errors.Is(err, otel.ErrRequest) || !errors.Is(err, evidence.ErrNotCanonical) || lines != nil {
			t.Errorf("%s: ReadRequest = %v, %v; want ErrRequest and ErrNotCanonical", name, lines, err)
			continue
		}
		for _, part := range contentOf {
			if strings.Contains(err.Error(), part) {
				t.Errorf("%s: the refusal %q names %q", name, err, part)
			}
		}
	}
	for _, canonical := range []string{bodyLine, canonicalDecided} {
		lines, err := otel.ReadRequest([]byte(requestWithBody(strconv.Quote(canonical))))
		if err != nil || len(lines) != 1 || string(lines[0].Bytes()) != canonical {
			t.Errorf("the plane's spelling %s: ReadRequest = %v, %v", canonical, lines, err)
		}
	}
}

// TestAMisspelledLineIsRefusedOverTheWire: over HTTP the misspelled body is
// answered 400, the trail keeps nothing of it and the log names none of its
// content; the canonical body is answered 200 and kept as its bytes.
func TestAMisspelledLineIsRefusedOverTheWire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trail.jsonl")
	w, err := trailfile.Open(path)
	if err != nil {
		t.Fatalf("opening the trail file: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	var logged bytes.Buffer
	raw, err := otel.NewReceiver(w, slog.New(slog.NewTextHandler(&logged, nil)), testCredential(t))
	if err != nil {
		t.Fatal(err)
	}
	h := carrying(raw)
	for name, c := range otherSpellings {
		if got := postBody(h, c.line); got != http.StatusBadRequest {
			t.Errorf("%s: answered %d, want 400", name, got)
		}
	}
	if trail := readTrail(t, path); len(trail) != 0 {
		t.Errorf("the trail file holds what refused records carried:\n%s", trail)
	}
	for _, part := range contentOf {
		if strings.Contains(logged.String(), part) {
			t.Errorf("the log names %q:\n%s", part, logged.String())
		}
	}
	if got := postBody(h, canonicalDecided); got != http.StatusOK {
		t.Errorf("the plane's spelling answered %d, want 200", got)
	}
	if trail := readTrail(t, path); string(trail) != canonicalDecided+"\n" {
		t.Errorf("the trail file holds\n%s\nwant\n%s", trail, canonicalDecided)
	}
}

// postBody sends line to h as the body of the one record of a request and
// returns the status.
func postBody(h http.Handler, line string) int {
	req := httptest.NewRequest(http.MethodPost, "/v1/logs", strings.NewReader(requestWithBody(strconv.Quote(line))))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}
