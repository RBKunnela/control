package otel_test

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/guardana/control/adapters/otel"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/spool"
	"github.com/guardana/control/internal/trailfile"
)

// nanos is a reading with nanoseconds, which a timestamp spells in nine
// fraction digits.
var nanos = time.Date(2026, time.September, 11, 12, 0, 0, 123456789, time.UTC)

// planeLines are the lines a plane seals over events whose JSON holds maps of
// several keys, 64-bit integers at their bounds and timestamps with
// nanoseconds.
func planeLines(t *testing.T) []evidence.Line {
	t.Helper()
	ids := evidence.IDs{RequestID: "req-plane", ProjectID: "proj-1", TenantID: "tenant-1"}
	n := 0
	b, err := evidence.NewBuilder(ids, controlv1.EnforcementMode_ENFORCEMENT_MODE_ENFORCE,
		func() time.Time { return nanos }, func() string { n++; return "plane-" + strconv.Itoa(n) })
	if err != nil {
		t.Fatal(err)
	}
	env := &controlv1.ActionEnvelope{
		SchemaVersion: "1.0", RequestId: "req-plane", ProjectId: "proj-1", TenantId: "tenant-1",
		Principal:  &controlv1.Principal{Id: "user-1", Attributes: map[string]string{"z": "1", "a": "2", "m": "3"}},
		Context:    &controlv1.RunContext{Budgets: map[string]int64{"tokens": math.MaxInt64, "calls": math.MinInt64}},
		OccurredAt: timestamppb.New(nanos),
	}
	decision := &controlv1.Decision{
		SchemaVersion: "1.0", RequestId: "req-plane", DecisionLatencyUs: math.MaxInt64, DecidedAt: timestamppb.New(nanos),
		Obligations: []*controlv1.Obligation{{Type: "cap_amount", Params: map[string]string{"max": "1000", "currency": "EUR"}}},
	}
	var lines []evidence.Line
	for _, event := range []func() *controlv1.Event{
		func() *controlv1.Event { return b.Proposed(env) },
		func() *controlv1.Event { return b.Decided(decision) },
		func() *controlv1.Event { return b.Started("exec-1") },
		func() *controlv1.Event {
			return b.Completed(&controlv1.ActionResult{SchemaVersion: "1.0", StartedAt: timestamppb.New(nanos)})
		},
	} {
		line, err := b.Seal(event())
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	return lines
}

// peerSpellings are events as another encoder writes them: members in another
// order, whitespace, a map's keys unsorted, a 64-bit integer as a number, an
// escaped letter and a fraction in fewer digits. This build spells each one
// otherwise.
var peerSpellings = []string{
	`{ "schemaVersion":"1.0", "tenantId":"tenant-1", "projectId":"proj-1", "requestId":"req-peer",` +
		` "kind":"EVENT_KIND_ACTION_PROPOSED", "eventId":"peer-1", "occurredAt":"2026-09-11T12:00:00.12Z",` +
		` "proposed":{"principal":{"attributes":{"z":"1","a":"2"},"id":"user-\u0031"},` +
		`"context":{"budgets":{"tokens":9223372036854775807}}} }`,
	`{"eventId":"peer-2","prevEventId":"peer-1","kind":"EVENT_KIND_POLICY_DECIDED","requestId":"req-peer",` +
		`"tenantId":"tenant-1","projectId":"proj-1","schemaVersion":"1.0",` +
		`"decision":{"decisionLatencyUs":-9223372036854775808,"decidedAt":"2026-09-11T12:00:00.000000001Z"}}`,
}

// peerLines are peerSpellings as lines, after the test confirms that this
// build's encoder would write each of them differently.
func peerLines(t *testing.T) []evidence.Line {
	t.Helper()
	var lines []evidence.Line
	for _, spelled := range peerSpellings {
		line, err := evidence.ParseLine([]byte(spelled))
		if err != nil {
			t.Fatalf("a peer's line was refused: %v", err)
		}
		var again bytes.Buffer
		if err := evidence.EncodeJSONL(&again, []*controlv1.Event{line.Event()}); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(bytes.TrimSuffix(again.Bytes(), []byte{'\n'}), line.Bytes()) {
			t.Fatalf("this build spells %s the same; the case examines nothing", spelled)
		}
		lines = append(lines, line)
	}
	return lines
}

// teeSink keeps the bytes of every line the receiver hands it and passes the
// lines on.
type teeSink struct {
	next otel.Sink
	mu   sync.Mutex
	got  [][]byte
}

func (s *teeSink) Append(ctx context.Context, lines []evidence.Line) error {
	if err := s.next.Append(ctx, lines); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range lines {
		s.got = append(s.got, bytes.Clone(l.Bytes()))
	}
	return nil
}

// joined is lines, each with a line end, in order.
func joined(lines [][]byte) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// exportedEvents is the body of every event record of an evidence export.
func exportedEvents(t *testing.T, export []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for _, rec := range bytes.Split(bytes.TrimSuffix(export, []byte{'\n'}), []byte{'\n'}) {
		if !bytes.HasPrefix(rec, []byte(`{"type":"event",`)) {
			continue
		}
		at := bytes.Index(rec, []byte(`","event":`))
		if at < 0 || !bytes.HasSuffix(rec, []byte{'}'}) {
			t.Fatalf("an event record of another shape: %s", rec)
		}
		out = append(out, rec[at+len(`","event":`):len(rec)-1])
	}
	return out
}

// TestALineIsTheSameBytesAtEveryHop: the lines a plane sealed are the same
// bytes in the spool, out of its reader, in the exporter's request, in the
// collector's receive, in its trail segments and in the evidence export. A
// line another encoder spelled never passes the collector; appended to the
// trail log it is kept, and exported, as its bytes too.
func TestALineIsTheSameBytesAtEveryHop(t *testing.T) {
	plane, peer := planeLines(t), peerLines(t)
	want := bytesOf(plane)
	s, _ := spoolHolding(t, plane, want)
	logDir := filepath.Join(t.TempDir(), "trail")
	log, err := trailfile.OpenLog(trailfile.LogConfig{Dir: logDir, Tenant: "tenant-1", Project: "proj-1", SegmentBytes: 1 << 20, MaxBytes: 1 << 22})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	tee := &teeSink{next: log}
	c := &bodyTap{next: newReceiver(t, tee)}
	srv := httptest.NewTLSServer(c)
	t.Cleanup(srv.Close)
	e := exporterTo(t, s, srv, otel.Options{InFlight: 1, MaxBatch: 3, Linger: 10 * time.Millisecond})
	runUntil(t, e, func() bool { return e.Stats().Acknowledged == uint64(len(want)) })

	expectSame(t, "the exporter's requests carry", c.lines(t), want)
	tee.mu.Lock()
	expectSame(t, "the collector received", tee.got, want)
	tee.mu.Unlock()
	if err := log.Append(context.Background(), peer); err != nil {
		t.Fatalf("the trail log refused a peer's lines: %v", err)
	}
	want = append(want, bytesOf(peer)...)
	segments, err := trailfile.LogBytes(logDir, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	expectSame(t, "the trail segments hold", bytes.Split(bytes.TrimSuffix(segments, []byte{'\n'}), []byte{'\n'}), want)
	var export bytes.Buffer
	if _, err := trailfile.ExportLog(logDir, trailfile.Query{Limit: 100}, &export); err != nil {
		t.Fatal(err)
	}
	expectSame(t, "the export carries", exportedEvents(t, export.Bytes()), want)
}

// bytesOf is the bytes of each line, copied.
func bytesOf(lines []evidence.Line) [][]byte {
	out := make([][]byte, 0, len(lines))
	for _, l := range lines {
		out = append(out, bytes.Clone(l.Bytes()))
	}
	return out
}

// spoolHolding appends lines to a new spool and checks that its segments, and
// a reader of it, hold want. It returns the spool and its directory.
func spoolHolding(t *testing.T, lines []evidence.Line, want [][]byte) (*spool.Spool, string) {
	t.Helper()
	s, dir := openSpoolIn(t, 1<<20)
	for _, l := range lines {
		if err := s.Append(context.Background(), l); err != nil {
			t.Fatalf("the spool refused a line: %v", err)
		}
	}
	var stored [][]byte
	for _, l := range storedLines(t, dir) {
		stored = append(stored, []byte(strings.TrimSuffix(l, "\n")))
	}
	expectSame(t, "the spool holds", stored, want)
	r := reader(t, s)
	var read [][]byte
	for range want {
		line, _, err := r.NextLine(context.Background())
		if err != nil {
			t.Fatalf("the reader: %v", err)
		}
		read = append(read, line.Bytes())
	}
	expectSame(t, "the reader hands out", read, want)
	return s, dir
}

// expectSame holds the lines a hop kept to want, byte for byte and in order.
func expectSame(t *testing.T, hop string, got, want [][]byte) {
	t.Helper()
	if !bytes.Equal(joined(got), joined(want)) || len(got) != len(want) {
		t.Errorf("%s\n%s\nwant\n%s", hop, joined(got), joined(want))
	}
}

// bodyTap keeps every log record body of the requests it passes on.
type bodyTap struct {
	next   http.Handler
	mu     sync.Mutex
	bodies [][]byte
}

func (c *bodyTap) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	c.mu.Lock()
	c.bodies = append(c.bodies, body)
	c.mu.Unlock()
	req.Body = io.NopCloser(bytes.NewReader(body))
	c.next.ServeHTTP(w, req)
}

// lines is every record body the requests carried, in order.
func (c *bodyTap) lines(t *testing.T) [][]byte {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]byte
	for _, body := range c.bodies {
		for _, l := range bodyLines(t, body) {
			out = append(out, []byte(strings.TrimSuffix(l, "\n")))
		}
	}
	return out
}

// TestAQuarantinedLineIsKeptAsItsBytes: a line another encoder spelled is
// carried to the collector as its bytes, refused there for good and kept in
// the plane's quarantine as the bytes the plane stored; the collector keeps
// none of it.
func TestAQuarantinedLineIsKeptAsItsBytes(t *testing.T) {
	peer := peerLines(t)[:1]
	want := bytesOf(peer)
	s, dir := spoolHolding(t, peer, want)
	tee := &teeSink{next: keepNothing{}}
	c := &bodyTap{next: newReceiver(t, tee)}
	srv := httptest.NewTLSServer(c)
	t.Cleanup(srv.Close)
	e := exporterTo(t, s, srv, fast(otel.Options{InFlight: 1}))
	runUntil(t, e, func() bool { return e.Stats().Quarantined == 1 })
	carried := c.lines(t)
	if len(carried) == 0 {
		t.Fatal("no request reached the collector")
	}
	for _, line := range carried {
		expectSame(t, "a request carried", [][]byte{line}, want)
	}
	tee.mu.Lock()
	if len(tee.got) != 0 {
		t.Errorf("the collector kept a peer's spelling:\n%s", joined(tee.got))
	}
	tee.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(dir, "quarantine.log")) //nolint:gosec // G304: the spool's quarantine under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	const header = 8
	if len(raw) < header || !bytes.Equal(raw[header:], joined(want)) {
		t.Errorf("the quarantine holds\n%q\nwant one framed record of\n%s", raw, want[0])
	}
}

// keepNothing is a sink that takes every line and keeps none.
type keepNothing struct{}

func (keepNothing) Append(context.Context, []evidence.Line) error { return nil }
