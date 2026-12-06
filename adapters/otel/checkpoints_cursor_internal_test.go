package otel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// memCursor is a checkpoint cursor in memory, recording each store.
type memCursor struct {
	mu      sync.Mutex
	at      uint64
	loadErr error
	stored  []uint64
}

func (m *memCursor) Load() (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.at, m.loadErr
}

func (m *memCursor) Store(at uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.at, m.stored = at, append(m.stored, at)
	return nil
}

func (m *memCursor) last() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.at
}

// authenticatedExporter is an exporter to srv with the credential bothSinks
// takes.
func authenticatedExporter(t *testing.T, srv *httptest.Server) *Exporter {
	t.Helper()
	_, r, _ := spoolOf(t, 0)
	e, err := New(Options{Endpoint: srv.URL, Client: srv.Client(), InFlight: 1, Timeout: 2 * time.Second, Backoff: time.Millisecond,
		Headers: map[string]string{"Authorization": "Bearer " + checkpointToken},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil))}, r)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// runCheckpoints runs a checkpoint exporter over lines into a receiver until
// the cursor stands at the end, and returns the lines the receiver kept.
func runCheckpoints(t *testing.T, lines [][]byte, cursor CheckpointCursor, at func() uint64) (*pagesOf, [][]byte) {
	t.Helper()
	h, _, cps := bothSinks(t)
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	e := authenticatedExporter(t, srv)
	src := &pagesOf{lines: lines}
	c := e.Checkpoints(src.read, cursor, CheckpointHooks{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	end := uint64(len(lines))
	waitFor(t, "the cursor at the end", func() bool { return at() == end })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cps.mu.Lock()
	defer cps.mu.Unlock()
	return src, cps.lines
}

// TestTheCheckpointExporterResumesFromItsCursor: an exporter starts from the
// position its cursor loads, sends only what follows, and stores the
// position after each run of checkpoints a collector took.
func TestTheCheckpointExporterResumesFromItsCursor(t *testing.T) {
	lines := checkpointLines(t, 5)
	cursor := &memCursor{at: 3}
	src, kept := runCheckpoints(t, lines, cursor, cursor.last)
	if src.askedFor(0) || !src.askedFor(3) {
		t.Errorf("asked for %v, want from 3 and never 0", src.asked)
	}
	if len(kept) != 2 || string(kept[0]) != string(lines[3]) || string(kept[1]) != string(lines[4]) {
		t.Errorf("the collector kept %d lines, want checkpoints 4 and 5", len(kept))
	}
	if len(cursor.stored) == 0 || cursor.stored[len(cursor.stored)-1] != 5 {
		t.Errorf("stored %v, want 5 last", cursor.stored)
	}
}

// TestACursorThatCannotLoadStartsAtTheLogsStart: a cursor whose load fails
// sends the whole log again, as a collector skips what it holds.
func TestACursorThatCannotLoadStartsAtTheLogsStart(t *testing.T) {
	lines := checkpointLines(t, 3)
	cursor := &memCursor{at: 2, loadErr: errors.New("damaged")}
	src, kept := runCheckpoints(t, lines, cursor, cursor.last)
	if !src.askedFor(0) || len(kept) != 3 {
		t.Errorf("asked for %v and %d lines kept, want from 0 and 3", src.asked, len(kept))
	}
}

// TestNoCursorKeepsThePositionInMemory: a nil cursor starts at the log's
// first line, as before a cursor was kept.
func TestNoCursorKeepsThePositionInMemory(t *testing.T) {
	lines := checkpointLines(t, 2)
	src := &pagesOf{lines: lines}
	h, _, cps := bothSinks(t)
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	e := authenticatedExporter(t, srv)
	c := e.Checkpoints(src.read, nil, CheckpointHooks{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	waitFor(t, "both kept", func() bool { return cps.count() == 2 && src.askedFor(2) })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
