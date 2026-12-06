package otel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/evidencetest"
)

const checkpointToken = "checkpoint-test-token-0123456789abcdef"

// checkpointLines signs n chained checkpoints.
func checkpointLines(t *testing.T, n int) [][]byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	var out [][]byte
	prev := ""
	for i := range n {
		cp := &evidencev1alpha1.Checkpoint{PlaneId: "plane-a", TenantId: "acme", ProjectId: "orders",
			Sequence: uint64(i + 1), PrevCheckpointDigest: prev,
			IssuedAt: timestamppb.New(time.Date(2026, time.March, 1, 12, i, 0, 0, time.UTC))}
		line, digest, err := checkpointfile.Sign(cp, key)
		if err != nil {
			t.Fatal(err)
		}
		out, prev = append(out, line), digest
	}
	return out
}

// requestOf is one request holding records.
func requestOf(t *testing.T, records ...logRecord) []byte {
	t.Helper()
	body, err := json.Marshal(exportLogsServiceRequest{ResourceLogs: []resourceLogs{{
		ScopeLogs: []scopeLogs{{Scope: instrumentationScope{Name: "s"}, LogRecords: records}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func record(body string, attrs ...keyValue) logRecord {
	return logRecord{SeverityNumber: severityInfo, SeverityText: severityInfoText, Body: anyValue{StringValue: body}, Attributes: attrs}
}

var checkpointMark = attribute(RecordTypeKey, CheckpointRecordType)

// TestACheckpointRequestCarriesEachLineMarked: every record is marked with
// the one attribute and carries its line byte for byte.
func TestACheckpointRequestCarriesEachLineMarked(t *testing.T) {
	lines := checkpointLines(t, 3)
	body, err := encodeCheckpoints(lines)
	if err != nil {
		t.Fatal(err)
	}
	var req exportLogsServiceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	for i, rec := range req.ResourceLogs[0].ScopeLogs[0].LogRecords {
		if len(rec.Attributes) != 1 || rec.Attributes[0].Key != brand.OTelNamespace+".record_type" || rec.Attributes[0].Value.StringValue != "checkpoint" {
			t.Errorf("record %d carries %v", i, rec.Attributes)
		}
	}
	got, err := ReadRecords(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Evidence) != 0 || len(got.Checkpoints) != 3 {
		t.Fatalf("read %d evidence lines and %d checkpoints", len(got.Evidence), len(got.Checkpoints))
	}
	for i := range lines {
		if !bytes.Equal(got.Checkpoints[i], lines[i]) {
			t.Errorf("checkpoint %d is not the line sent", i+1)
		}
	}
}

// TestAReceiverReadsOneRecordTypeARequest: a request mixing the types, a
// record of another type, a marked evidence line, a marked line with a line
// end, of another payload type or whose payload is no checkpoint, and an
// unmarked envelope are refused.
func TestAReceiverReadsOneRecordTypeARequest(t *testing.T) {
	cp := string(checkpointLines(t, 1)[0])
	ev := string(evidencetest.LineOf(t, sample(1)).Bytes())
	other := strings.Replace(cp, "agent-checkpoint", "agent-checkpoinx", 1)
	var env map[string]any
	if err := json.Unmarshal([]byte(cp), &env); err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString([]byte(`{"planeId":"plane-a","sequence":"0"}`))
	notCheckpoint, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"evidence and a checkpoint": requestOf(t, record(ev), record(cp, checkpointMark)),
		"another record type":       requestOf(t, record(cp, attribute(RecordTypeKey, "seal"))),
		"an empty record type":      requestOf(t, record(cp, attribute(RecordTypeKey, ""))),
		"the mark twice":            requestOf(t, record(cp, checkpointMark, checkpointMark)),
		"a marked evidence line":    requestOf(t, record(ev, checkpointMark)),
		"a line end":                requestOf(t, record(cp+"\n", checkpointMark)),
		"another payload type":      requestOf(t, record(other, checkpointMark)),
		"a payload no checkpoint":   requestOf(t, record(string(notCheckpoint), checkpointMark)),
		"an unmarked checkpoint":    requestOf(t, record(cp)),
	}
	for name, body := range cases {
		if _, err := ReadRecords(body); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: ReadRecords = %v", name, err)
		}
	}
	if got, err := ReadRecords(requestOf(t, record(ev))); err != nil || len(got.Evidence) != 1 {
		t.Errorf("an evidence line: %v, %v", got, err)
	}
}

// TestAnOlderReaderRefusesACheckpointRecord: the evidence reader of a
// collector that keeps no checkpoints refuses the request outright.
func TestAnOlderReaderRefusesACheckpointRecord(t *testing.T) {
	body, err := encodeCheckpoints(checkpointLines(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRequest(body); !errors.Is(err, ErrRequest) {
		t.Fatalf("ReadRequest = %v", err)
	}
}

// pagesOf is a checkpoint source over lines, recording each position asked.
type pagesOf struct {
	mu    sync.Mutex
	lines [][]byte
	asked []uint64
}

func (p *pagesOf) read(after uint64, limit int) (CheckpointPage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, after)
	end := min(int(after)+limit, len(p.lines)) //nolint:gosec // G115: a small test position
	if int(after) >= end {                     //nolint:gosec // G115: a small test position
		return CheckpointPage{Next: after}, nil
	}
	return CheckpointPage{Lines: p.lines[after:end], Next: uint64(end)}, nil //nolint:gosec // G115: a small test count
}

func (p *pagesOf) askedFor(at uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.asked {
		if a == at {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestACheckpointAnOlderCollectorRefusesIsQuarantined: refused as a record
// three times running, each checkpoint is quarantined, counted and passed.
func TestACheckpointAnOlderCollectorRefusesIsQuarantined(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		if _, err := ReadRequest(body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_, r, _ := spoolOf(t, 0)
	src := &pagesOf{lines: checkpointLines(t, 2)}
	var quarantined, accepted atomic.Int32
	c := exporterOver(t, r, srv).Checkpoints(src.read, nil, CheckpointHooks{
		Quarantined: func(n int) { quarantined.Add(int32(n)) }, Accepted: func() { accepted.Add(1) }}) //nolint:gosec // G115: a small test count
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "both quarantined and the position past them", func() bool { return quarantined.Load() == 2 && src.askedFor(2) })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := c.Stats(); st.Quarantined != 2 || st.Accepted != 0 || accepted.Load() != 0 || requests.Load() != 1+2*maxRefusals {
		t.Errorf("stats %+v, %d requests", st, requests.Load())
	}
}

type evidenceSink struct {
	mu    sync.Mutex
	lines []evidence.Line
}

func (s *evidenceSink) Append(_ context.Context, lines []evidence.Line) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, lines...)
	return nil
}

func (s *evidenceSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.lines)
}

type checkpointSink struct {
	mu    sync.Mutex
	lines [][]byte
}

func (s *checkpointSink) AppendCheckpoints(_ context.Context, lines [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, lines...)
	return nil
}

func (s *checkpointSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.lines)
}

// bothSinks is a receiver keeping evidence and checkpoints, each in a sink
// of its own.
func bothSinks(t *testing.T) (http.Handler, *evidenceSink, *checkpointSink) {
	t.Helper()
	cred, err := NewCredential(checkpointToken)
	if err != nil {
		t.Fatal(err)
	}
	ev, cps := &evidenceSink{}, &checkpointSink{}
	h, err := NewReceiver(ev, slog.New(slog.NewTextHandler(io.Discard, nil)), cred, WithCheckpoints(cps))
	if err != nil {
		t.Fatal(err)
	}
	return h, ev, cps
}

// mixWatch counts the requests that reach it holding marked and unmarked
// records both.
type mixWatch struct {
	mu    sync.Mutex
	mixed int
}

func (m *mixWatch) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		marked := strings.Count(string(body), RecordTypeKey)
		if all := strings.Count(string(body), `"severityNumber"`); marked != 0 && marked != all {
			m.mu.Lock()
			m.mixed++
			m.mu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	})
}

func (m *mixWatch) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mixed
}

// TestCheckpointsAndEvidenceTravelInRequestsOfTheirOwn: with both exporters
// draining into one receiver, every request is all evidence or all
// checkpoints, and each sink gets its own records as sent.
func TestCheckpointsAndEvidenceTravelInRequestsOfTheirOwn(t *testing.T) {
	h, ev, cps := bothSinks(t)
	watch := &mixWatch{}
	srv := httptest.NewTLSServer(watch.wrap(h))
	defer srv.Close()
	_, reader, _ := spoolOf(t, 3)
	e, err := New(Options{Endpoint: srv.URL, Client: srv.Client(), InFlight: 1, Timeout: 2 * time.Second, Backoff: time.Millisecond,
		MaxBatch: 2, Headers: map[string]string{"Authorization": "Bearer " + checkpointToken},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, reader)
	if err != nil {
		t.Fatal(err)
	}
	lines := checkpointLines(t, 3)
	var accepted atomic.Int32
	c := e.Checkpoints((&pagesOf{lines: lines}).read, nil, CheckpointHooks{Accepted: func() { accepted.Add(1) }})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 2)
	go func() { done <- e.Run(ctx) }()
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "every record kept", func() bool { return ev.count() == 3 && cps.count() == 3 })
	cancel()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if n := watch.count(); n > 0 {
		t.Errorf("%d requests mixed the record types", n)
	}
	for i := range lines {
		if !bytes.Equal(cps.lines[i], lines[i]) {
			t.Errorf("checkpoint %d was not kept as sent", i+1)
		}
	}
	if accepted.Load() != 2 || c.Stats().Accepted != 3 {
		t.Errorf("accepted %d requests, %+v", accepted.Load(), c.Stats())
	}
}
