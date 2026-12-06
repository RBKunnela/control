package main

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policykey"
)

// planeKeyFile writes the public key of testCheckpointKey for trail verify
// into a directory of its own.
func planeKeyFile(t *testing.T) string {
	t.Helper()
	pub, _ := testCheckpointKey.Public().(ed25519.PublicKey)
	path := filepath.Join(t.TempDir(), "plane-a.pub")
	if err := os.WriteFile(path, []byte(policykey.FormatPublic(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// forkedSecond is a checkpoint of plane-a at sequence 2 that follows another
// first checkpoint than signedCheckpoints' does.
func forkedSecond(t *testing.T) []byte {
	t.Helper()
	cp := &evidencev1alpha1.Checkpoint{PlaneId: "plane-a", TenantId: "acme", ProjectId: "orders", Sequence: 2,
		PrevCheckpointDigest: checkpoint.Digest([]byte("another first checkpoint")),
		IssuedAt:             timestamppb.New(time.Date(2026, time.March, 1, 13, 0, 0, 0, time.UTC))}
	line, _, err := checkpointfile.Sign(cp, testCheckpointKey)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// TestACollectorSkipsAResendAndKeepsAFork: a checkpoint sent again is
// answered as accepted, skipped and counted, so what the collector exports
// verifies with no replay; one of a sequence it holds with other bytes is
// kept and counted, and trail verify reads the fork.
func TestACollectorSkipsAResendAndKeepsAFork(t *testing.T) {
	dir := filepath.Join(shortTempDir(t), "trail")
	c := collectFor(t, dir)
	lines := signedCheckpoints(t, "acme", "orders", 3)
	for _, body := range [][]byte{otlpRecords(t, "checkpoint", lines...), otlpRecords(t, "checkpoint", lines[1])} {
		if status := c.post(t, body); status != http.StatusOK {
			t.Fatalf("a request of checkpoints was answered %d: %s", status, c.stderr.String())
		}
	}
	if got := len(collectedCheckpointLines(t, dir)); got != 3 {
		t.Fatalf("the collector holds %d checkpoints after a resend, want 3", got)
	}
	if said := c.stderr.String(); !strings.Contains(said, "checkpoint_duplicates=1") {
		t.Errorf("the resend was not counted: %s", said)
	}
	key, out := planeKeyFile(t), t.TempDir()
	status, said := verifyCollected(t, dir, out, key, func(b []byte) []byte { return b })
	if status != exitOK || strings.Contains(said, "replay") {
		t.Fatalf("the collected checkpoints after a resend: %d\n%s", status, said)
	}
	if status := c.post(t, otlpRecords(t, "checkpoint", forkedSecond(t))); status != http.StatusOK {
		t.Fatalf("a forked checkpoint was answered %d: %s", status, c.stderr.String())
	}
	if got := len(collectedCheckpointLines(t, dir)); got != 4 {
		t.Fatalf("the collector holds %d checkpoints after a fork, want 4", got)
	}
	if said := c.stderr.String(); !strings.Contains(said, "checkpoint_forks=1") {
		t.Errorf("the fork was not counted: %s", said)
	}
	status, said = verifyCollected(t, dir, out, key, func(b []byte) []byte { return b })
	if status != exitFail || !strings.Contains(said, `chain "plane-a" fork `) {
		t.Errorf("the collected checkpoints after a fork: %d\n%s", status, said)
	}
	c.stop(t)
}

// TestARestartedPlaneSendsNothingTwice: a plane that shipped two checkpoints
// and stopped starts again against the same collector, which then holds
// every checkpoint of the plane's log once, its first run's stop included;
// what it exports verifies with no replay, and the restart resent at most
// the stop's checkpoint, whose delivery the stop may have cut.
func TestARestartedPlaneSendsNothingTwice(t *testing.T) {
	tr := newTree(t)
	signCheckpoints(t, tr, testCheckpointKey)
	dir := filepath.Join(shortTempDir(t), "trail")
	c := collectFor(t, dir)
	exportTo(t, c.url)
	setEnv(t, "export.headers.Authorization", "Bearer "+collectToken)
	setEnv(t, "upstreams.0.endpoint", upstream(t))
	setEnv(t, "listener.address", "127.0.0.1:0")
	setEnv(t, "health.address", "")
	first := runPlane(t, tr, 50*time.Millisecond, time.Minute)
	requireSigning(t, first.p.checkpoints)
	cursor := checkpointlog.NewCursor(filepath.Join(tr.dir, "spool"), first.p.checkpoints.log.Manifest().LogID)
	for i, id := range []string{"ord-1", "ord-2"} {
		mustAnswer(t, first, id)
		waitUntil(t, "a checkpoint of the call shipped and the cursor past it", func() bool {
			at, err := cursor.Load()
			return err == nil && at >= uint64(i+1) && len(collectedCheckpointLines(t, dir)) >= i+1 //nolint:gosec // G115: a small test count
		})
	}
	stopAndRelease(t, first)
	firstLines := mustLines(t, tr)
	stopOfFirst := firstLines[len(firstLines)-1]
	second := runPlane(t, tr, 50*time.Millisecond, time.Minute)
	requireSigning(t, second.p.checkpoints)
	mustAnswer(t, second, "ord-3")
	out, key := t.TempDir(), planeKeyFile(t)
	waitVerified(t, dir, out, key, "verified=3 ")
	stopAndRelease(t, second)
	waitUntil(t, "the first run's stop checkpoint collected", func() bool {
		return slices.ContainsFunc(collectedCheckpointLines(t, dir), func(l []byte) bool { return bytes.Equal(l, stopOfFirst) })
	})
	status, said := verifyCollected(t, dir, out, key, func(b []byte) []byte { return b })
	if status != exitOK || strings.Contains(said, "replay") {
		t.Errorf("the collected trail after a restart: %d\n%s", status, said)
	}
	if logged := c.stderr.String(); strings.Contains(logged, "checkpoint_duplicates=2") {
		t.Errorf("the restart resent more than the stop's checkpoint:\n%s", logged)
	}
	c.stop(t)
}

// mustAnswer calls read_order id on r and fails unless the upstream answered.
func mustAnswer(t *testing.T, r *runningPlane, id string) {
	t.Helper()
	if res := <-r.call(id); res == nil || resultText(res) != upstreamAnswer {
		t.Fatalf("call %s was answered %+v", id, res)
	}
}

// stopAndRelease stops r cleanly and closes its plane, so another may start
// on the same tree.
func stopAndRelease(t *testing.T, r *runningPlane) {
	t.Helper()
	if err := r.stopped(t); err != nil {
		t.Fatal(err)
	}
	if err := r.p.close(); err != nil {
		t.Fatal(err)
	}
	r.released = true
}

// TestACursorPastTheLogReadsFromItsStart: a position past the log's end,
// as a cursor left by a log made again stores, reads from its first line; a
// position inside it reads what follows.
func TestACursorPastTheLogReadsFromItsStart(t *testing.T) {
	dir := t.TempDir()
	lines := signedCheckpoints(t, "acme", "orders", 2)
	keepLog(t, dir, lines)
	for _, c := range []struct {
		after uint64
		first int
	}{{5, 0}, {3, 0}, {1, 1}, {2, 2}} {
		page, err := readCheckpoints(dir, c.after, 10)
		if err != nil || page.Next != 2 || !slices.EqualFunc(page.Lines, lines[c.first:], bytes.Equal) {
			t.Errorf("after %d: %d lines, next %d, %v; want from line %d", c.after, len(page.Lines), page.Next, err, c.first+1)
		}
	}
}

// TestACollectorTakesARespelledResendAsADuplicate: a checkpoint sent again in
// other bytes, the same envelope spelled another way, is skipped as a
// duplicate, so what the collector exports holds the first spelling only and
// verifies with neither a replay nor a fork.
func TestACollectorTakesARespelledResendAsADuplicate(t *testing.T) {
	dir := filepath.Join(shortTempDir(t), "trail")
	c := collectFor(t, dir)
	lines := signedCheckpoints(t, "acme", "orders", 2)
	respelled := bytes.Replace(lines[1], []byte(`{"payloadType":`), []byte(`{ "payloadType":`), 1)
	for _, body := range [][]byte{otlpRecords(t, "checkpoint", lines...), otlpRecords(t, "checkpoint", respelled)} {
		if status := c.post(t, body); status != http.StatusOK {
			t.Fatalf("a request of checkpoints was answered %d: %s", status, c.stderr.String())
		}
	}
	if got := collectedCheckpointLines(t, dir); !slices.EqualFunc(got, lines, bytes.Equal) {
		t.Fatalf("the collector holds %d checkpoints after a respelled resend, want the 2 it took first", len(got))
	}
	if said := c.stderr.String(); !strings.Contains(said, "checkpoint_duplicates=1") || strings.Contains(said, "checkpoint_forks") {
		t.Errorf("the respelled resend was not counted as a duplicate: %s", said)
	}
	status, said := verifyCollected(t, dir, t.TempDir(), planeKeyFile(t), func(b []byte) []byte { return b })
	if status != exitOK || strings.Contains(said, "replay") || strings.Contains(said, "fork") {
		t.Errorf("the collected checkpoints after a respelled resend: %d\n%s", status, said)
	}
	c.stop(t)
}
