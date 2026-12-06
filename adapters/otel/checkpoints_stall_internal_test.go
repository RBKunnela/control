package otel

import (
	"bytes"
	"context"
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
)

// stallWatch records the Stalled hook, and what it stood at as each step of
// the exporter began, so the step that set it is known exactly.
type stallWatch struct {
	stalled atomic.Bool
	mu      sync.Mutex
	before  []bool
}

func (w *stallWatch) hook(stalled bool) { w.stalled.Store(stalled) }

// step notes the hook's state as one read or one send begins.
func (w *stallWatch) step() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.before = append(w.before, w.stalled.Load())
}

// at is the hook's state as step n, counted from 1, began.
func (w *stallWatch) at(n int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.before[n-1]
}

func (w *stallWatch) steps() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.before)
}

// TestACheckpointLogThatCannotBeReadStallsTheExport: reads that fail
// StalledAfter-1 times running leave the export flowing, StalledAfter times
// stall it, and a read that finds nothing left to send clears it. The read
// error is logged at Warn once for each run of failures.
func TestACheckpointLogThatCannotBeReadStallsTheExport(t *testing.T) {
	var logs bytes.Buffer
	e := authenticatedExporter(t, httptest.NewTLSServer(http.NotFoundHandler()))
	e.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	w := &stallWatch{}
	var failing atomic.Bool
	failing.Store(true)
	c := e.Checkpoints(func(after uint64, _ int) (CheckpointPage, error) {
		w.step()
		if failing.Load() {
			return CheckpointPage{}, errors.New("segment 3: not a checkpoint envelope")
		}
		return CheckpointPage{Next: after}, nil
	}, nil, CheckpointHooks{Stalled: w.hook})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	readsTo := func(n int) {
		for w.steps() < n {
			c.Wake()
			time.Sleep(time.Millisecond)
		}
	}
	readsTo(StalledAfter + 1)
	if w.at(StalledAfter) || !w.at(StalledAfter+1) {
		t.Errorf("stalled before read %d: %v, before read %d: %v; want false then true",
			StalledAfter, w.at(StalledAfter), StalledAfter+1, w.at(StalledAfter+1))
	}
	failing.Store(false)
	n := w.steps()
	readsTo(n + 2)
	if w.at(n + 2) {
		t.Error("a read that found nothing left to send did not clear the stall")
	}
	failing.Store(true)
	readsTo(w.steps() + 2)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(logs.String(), "the checkpoint log could not be read"); got != 2 {
		t.Errorf("the read error was logged at Warn %d times over two runs of failures, want 2:\n%s", got, logs.String())
	}
}

// TestACollectorThatAcceptsNothingStallsTheExport: a send answered 503
// StalledAfter-1 times running leaves the export flowing, StalledAfter times
// stall it, and the next accepted send clears it.
func TestACollectorThatAcceptsNothingStallsTheExport(t *testing.T) {
	h, _, _ := bothSinks(t)
	w := &stallWatch{}
	var down atomic.Bool
	down.Store(true)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.step()
		if down.Load() {
			_, _ = io.Copy(io.Discard, r.Body)
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	e := authenticatedExporter(t, srv)
	src := &pagesOf{lines: checkpointLines(t, 1)}
	var accepted atomic.Int32
	c := e.Checkpoints(src.read, nil, CheckpointHooks{Stalled: w.hook, Accepted: func() { accepted.Add(1) }})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "a send past the stall", func() bool { return w.steps() >= StalledAfter+1 })
	if w.at(StalledAfter) || !w.at(StalledAfter+1) {
		t.Errorf("stalled before send %d: %v, before send %d: %v; want false then true",
			StalledAfter, w.at(StalledAfter), StalledAfter+1, w.at(StalledAfter+1))
	}
	down.Store(false)
	waitFor(t, "the send accepted and the stall cleared", func() bool { return accepted.Load() == 1 && !w.stalled.Load() })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestAnIdleCheckpointLogIsNotStalled: reads that find nothing to send, any
// number of times, never stall the export.
func TestAnIdleCheckpointLogIsNotStalled(t *testing.T) {
	e := authenticatedExporter(t, httptest.NewTLSServer(http.NotFoundHandler()))
	w := &stallWatch{}
	src := &pagesOf{}
	c := e.Checkpoints(func(after uint64, limit int) (CheckpointPage, error) {
		w.step()
		return src.read(after, limit)
	}, nil, CheckpointHooks{Stalled: w.hook})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	for w.steps() < 3*StalledAfter {
		c.Wake()
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.stalled.Load() {
		t.Error("an idle log stalled the export")
	}
}
