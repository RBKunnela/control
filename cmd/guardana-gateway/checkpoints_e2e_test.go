package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/guardana/control/adapters/otel"
	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policykey"
)

// collectFor is a collector of acme's orders in dir, as the fixture plane
// sends, requiring collectToken.
func collectFor(t *testing.T, dir string) *collecting {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c := &collecting{stdout: &syncBuffer{}, stderr: &syncBuffer{}, cancel: cancel, done: make(chan int, 1)}
	args := []string{"collect", "--listen", "unix://" + exportSocket(t), "--dir", dir, "--tenant", "acme", "--project", "orders",
		"--credential-file", credentialFile(t, collectToken)}
	go func() { c.done <- run(ctx, args, c.stdout, c.stderr) }()
	t.Cleanup(cancel)
	line := waitFor(t, c.stdout, "listening on ")
	_, url, _ := strings.Cut(line, "listening on ")
	c.url = strings.TrimSpace(url)
	return c
}

// verifyCollected exports the collector's trail and checkpoints in dir into
// out and runs trail verify over them, returning its status and output.
func verifyCollected(t *testing.T, dir, out, planeKey string, edit func([]byte) []byte) (int, string) {
	t.Helper()
	export, cps := filepath.Join(out, "export.jsonl"), filepath.Join(out, "checkpoints.jsonl")
	var x, c, errs bytes.Buffer
	if status := run(t.Context(), []string{"trail", "export", "--limit", "100000", dir}, &x, &errs); status != exitOK {
		t.Fatalf("trail export exited %d: %s", status, errs.String())
	}
	if status := run(t.Context(), []string{"trail", "checkpoints", dir}, &c, &errs); status != exitOK {
		t.Fatalf("trail checkpoints exited %d: %s", status, errs.String())
	}
	if err := os.WriteFile(export, edit(x.Bytes()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cps, c.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var v bytes.Buffer
	status := run(t.Context(), []string{"trail", "verify", "--export", export, "--checkpoints", cps,
		"--plane", "plane-a=" + planeKey, "--tenant", "acme", "--project", "orders"}, &v, &v)
	return status, v.String()
}

// TestAPlaneTrailVerifiesFromItsCollector: a plane signing checkpoints
// serves two calls and ships its trail and its checkpoints to a collector;
// what the collector exports verifies, and fails once one byte of a sealed
// line changes. The plane's own checkpoint export holds its clean stop.
func TestAPlaneTrailVerifiesFromItsCollector(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	dir := filepath.Join(shortTempDir(t), "trail")
	c := collectFor(t, dir)
	exportTo(t, c.url)
	setEnv(t, "export.headers.Authorization", "Bearer "+collectToken)
	setEnv(t, "upstreams.0.endpoint", upstream(t))
	setEnv(t, "listener.address", "127.0.0.1:0")
	setEnv(t, "health.address", "")
	planeKey := writePlaneKey(t, tr)
	r := runPlane(t, tr, 50*time.Millisecond, time.Minute)
	requireSigning(t, r.p.checkpoints)
	for _, id := range []string{"ord-1", "ord-2"} {
		if res := <-r.call(id); res == nil || resultText(res) != upstreamAnswer {
			t.Fatalf("call %s was answered %+v", id, res)
		}
	}
	out := t.TempDir()
	waitVerified(t, dir, out, planeKey, "verified=2 ")
	status, said := verifyCollected(t, dir, out, planeKey, func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"occurredAt":"20`), []byte(`"occurredAt":"21`), 1)
	})
	if status != exitFail || !strings.Contains(said, " altered ") {
		t.Errorf("a byte flipped in a sealed line: %d\n%s", status, said)
	}
	if err := r.stopped(t); err != nil {
		t.Fatal(err)
	}
	c.stop(t)
	entries := planeLog(t, tr)
	if len(entries) < 2 || entries[len(entries)-1].Sequence != uint64(len(entries)) {
		t.Errorf("the plane's own log holds %+v; want its interval checkpoints and its stop's", entries)
	}
}

// writePlaneKey writes the public key of testCheckpointKey for trail verify.
func writePlaneKey(t *testing.T, tr tree) string {
	t.Helper()
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	path := filepath.Join(tr.dir, "plane-a.pub")
	if err := os.WriteFile(path, []byte(policykey.FormatPublic(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// waitVerified waits until what the collector in dir holds verifies with
// want in its summary.
func waitVerified(t *testing.T, dir, out, planeKey, want string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, said := verifyCollected(t, dir, out, planeKey, func(b []byte) []byte { return b })
		switch {
		case status == exitOK && strings.Contains(said, want):
			return
		case time.Now().After(deadline):
			t.Fatalf("the collected trail did not verify: %d\n%s", status, said)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestACleanStopSealsWhatTheIntervalHasNot: a plane whose interval never
// passes keeps one checkpoint, its stop's, sealing the call it served.
func TestACleanStopSealsWhatTheIntervalHasNot(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	setEnv(t, "evidence.checkpoint_interval", "1h")
	setEnv(t, "upstreams.0.endpoint", upstream(t))
	setEnv(t, "listener.address", "127.0.0.1:0")
	setEnv(t, "health.address", "")
	r := runPlane(t, tr, 50*time.Millisecond, time.Minute)
	requireSigning(t, r.p.checkpoints)
	if res := <-r.call("ord-1"); res == nil || resultText(res) != upstreamAnswer {
		t.Fatalf("the call was answered %+v", res)
	}
	if err := r.stopped(t); err != nil {
		t.Fatal(err)
	}
	entries := planeLog(t, tr)
	if len(entries) != 1 {
		t.Fatalf("the plane kept %d checkpoints, want its stop's alone", len(entries))
	}
	env, _ := checkpointfile.ParseEnvelope(mustLines(t, tr)[0])
	cp, err := checkpoint.Decode(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if seals := cp.GetSeals(); len(seals) != 1 || seals[0].GetEventCount() < 2 {
		t.Errorf("the stop's checkpoint seals %v, want the one call's chain", seals)
	}
}

// TestACheckpointTheCollectorRefusesLeavesTheIntegrityUnknown: a collector
// that keeps no checkpoints refuses one three times and the plane passes it
// over, its integrity unknown until a collector accepts a later one.
func TestACheckpointTheCollectorRefusesLeavesTheIntegrityUnknown(t *testing.T) {
	var accepting atomic.Bool
	endpoint := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := otel.ReadRequest(body); err != nil && !accepting.Load() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	exportTo(t, endpoint)
	setEnv(t, "export.backoff", "1ms")
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.checkpoints.export.Run(ctx) }()
	p.checkpoints.stop()
	waitUntil(t, "the refused checkpoint quarantined", func() bool { return p.checkpoints.state.Has(checkpointer.CauseCollector) })
	if r := p.checkpoints.reading(); r.Export.Quarantined != 1 || r.Unknown[checkpointer.CauseCollector] != 1 {
		t.Errorf("reading %+v", r)
	}
	accepting.Store(true)
	p.checkpoints.stop()
	waitUntil(t, "a later checkpoint accepted", func() bool { return !p.checkpoints.state.Has(checkpointer.CauseCollector) })
	if state, _ := p.checkpoints.integrity(); state != checkpointer.StateKnown {
		t.Errorf("integrity %s after a later checkpoint was accepted", state)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestACollectorThatTakesNothingStallsTheExport: a collector that answers
// every checkpoint 503 leaves the integrity unknown for a stalled export,
// until it accepts one.
func TestACollectorThatTakesNothingStallsTheExport(t *testing.T) {
	var up atomic.Bool
	endpoint := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	exportTo(t, endpoint)
	setEnv(t, "export.backoff", "1ms")
	setEnv(t, "export.max_backoff", "1ms")
	p := tr.plane(t)
	requireSigning(t, p.checkpoints)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.checkpoints.export.Run(ctx) }()
	p.checkpoints.stop()
	waitUntil(t, "the export stalled", func() bool { return p.checkpoints.state.Has(checkpointer.CauseStalled) })
	if r := p.checkpoints.reading(); r.Unknown[checkpointer.CauseStalled] != 1 {
		t.Errorf("reading %+v", r)
	}
	up.Store(true)
	waitUntil(t, "the stall cleared", func() bool { return !p.checkpoints.state.Has(checkpointer.CauseStalled) })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
