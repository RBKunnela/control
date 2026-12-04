package otel_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/adapters/otel"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/trailfile"
)

// previewMarker stands for content a producer captured. The collector keeps
// no preview whatever the producer's capture setting was.
const previewMarker = "captured-by-the-producer"

// previewedEvents are a proposed action and its result as a producer that
// captured content sends them: each with its preview and the profile naming it.
func previewedEvents() []*controlv1.Event {
	const hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	head := func(id string, kind controlv1.EventKind) *controlv1.Event {
		return &controlv1.Event{EventId: id, Kind: kind, RequestId: "req-1", ProjectId: "proj-1", TenantId: "tenant-1", SchemaVersion: "1.0"}
	}
	proposed := head("evt-1", controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED)
	proposed.Payload = &controlv1.Event_Proposed{Proposed: &controlv1.ActionEnvelope{
		Arguments: &controlv1.Arguments{
			CanonicalHash:    hash,
			RedactedPreview:  `{"note": "` + previewMarker + `"}`,
			RedactionProfile: "profile-" + previewMarker,
		},
	}}
	result := head("evt-2", controlv1.EventKind_EVENT_KIND_ACTION_COMPLETED)
	result.Payload = &controlv1.Event_Result{Result: &controlv1.ActionResult{
		SchemaVersion:         "1.0",
		Status:                controlv1.ResultStatus_RESULT_STATUS_SUCCESS,
		ResultHash:            hash,
		RedactedResultPreview: "the tool said " + previewMarker,
		RedactionProfile:      "profile-" + previewMarker,
	}}
	return []*controlv1.Event{proposed, result}
}

// postEvent sends ev to h as the one record of a request and returns the status.
func postEvent(t *testing.T, h http.Handler, ev *controlv1.Event) int {
	t.Helper()
	var line bytes.Buffer
	if err := evidence.EncodeJSONL(&line, []*controlv1.Event{ev}); err != nil {
		t.Fatalf("encoding %s: %v", ev.GetEventId(), err)
	}
	body := requestWithBody(strconv.Quote(strings.TrimSuffix(line.String(), "\n")))
	req := httptest.NewRequest(http.MethodPost, "/v1/logs", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// TestAReceivedPreviewIsRefusedNotKept: a record carrying a preview or the
// profile naming one is refused 400, which its sender quarantines, and the
// trail file holds nothing it captured. The collector keeps each line as it
// was sent, so it cannot clear what a producer put there.
func TestAReceivedPreviewIsRefusedNotKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trail.jsonl")
	w, err := trailfile.Open(path)
	if err != nil {
		t.Fatalf("opening the trail file: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	raw, err := otel.NewReceiver(w, slog.New(slog.DiscardHandler), testCredential(t))
	if err != nil {
		t.Fatal(err)
	}
	h := carrying(raw)
	for _, ev := range previewedEvents() {
		if got := postEvent(t, h, ev); got != http.StatusBadRequest {
			t.Errorf("posting %s answered %d, want 400", ev.GetEventId(), got)
		}
		clearPreviews(ev, false)
		if got := postEvent(t, h, ev); got != http.StatusBadRequest {
			t.Errorf("posting %s with its profile and no preview answered %d, want 400", ev.GetEventId(), got)
		}
	}
	if trail := readTrail(t, path); len(trail) != 0 {
		t.Errorf("the trail file holds what refused records carried:\n%s", trail)
	}
	for _, ev := range previewedEvents() {
		clearPreviews(ev, true)
		if got := postEvent(t, h, ev); got != http.StatusOK {
			t.Errorf("posting %s without a preview answered %d, want 200", ev.GetEventId(), got)
		}
	}
	if trail := readTrail(t, path); bytes.Contains(trail, []byte(previewMarker)) || bytes.Count(trail, []byte{'\n'}) != 2 {
		t.Errorf("the trail file holds\n%s\nwant the two records without a preview", trail)
	}
}

// clearPreviews clears the previews on ev, and the profiles naming them too
// when profiles is set.
func clearPreviews(ev *controlv1.Event, profiles bool) {
	if a := ev.GetProposed().GetArguments(); a != nil {
		a.RedactedPreview = ""
		if profiles {
			a.RedactionProfile = ""
		}
	}
	if r := ev.GetResult(); r != nil {
		r.RedactedResultPreview = ""
		if profiles {
			r.RedactionProfile = ""
		}
	}
}

func readTrail(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
