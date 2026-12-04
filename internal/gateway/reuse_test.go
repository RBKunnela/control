package gateway_test

import (
	"context"
	"sync"
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/gateway"
)

// endings are the three ways an execution handed out is ended with the bytes
// it was authorized for, each with the kind of the closing record it appends.
var endings = []struct {
	name    string
	closing controlv1.EventKind
	end     func(h *harness, d gateway.Disposition) error
}{
	{"a close", kindCompleted, func(h *harness, d gateway.Disposition) error {
		return h.p.Close(context.Background(), d, d.AuthorizedArgs, result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS))
	}},
	{"an abort", kindFailed, func(h *harness, d gateway.Disposition) error {
		return h.p.Abort(context.Background(), d, gateway.AbortUnroutable)
	}},
	{"an abandon", kindFailed, func(h *harness, d gateway.Disposition) error {
		return h.p.Abandon(context.Background(), d)
	}},
}

// expectRefusedAsOpen asserts d is the refusal of a request whose id has a
// trail open: the plane's INDETERMINATE naming INVALID_FIELD_VALUE.
func expectRefusedAsOpen(t *testing.T, d gateway.Disposition) {
	t.Helper()
	expectBlock(t, d, verdictIndeterminate, codeInvalidFieldValue, gateway.PDPType)
}

// TestARequestIDStaysOpenUntilItsClosingRecordIsWritten: while the closing
// record of a request's execution is being appended, the same request id is
// refused as one with a trail open and writes nothing; once the ending
// returned, the id is admitted again and its new chain opens after the first
// chain's last line, so the two chains never interleave.
func TestARequestIDStaysOpenUntilItsClosingRecordIsWritten(t *testing.T) {
	for _, e := range endings {
		t.Run(e.name, func(t *testing.T) {
			h := build(t, modeEnforce, snapshot(t, allowWrites))
			first := h.admit(requestNamed(writeEnvelope(), "req-a"), []byte(`{}`))
			if first.Action != core.Execute {
				t.Fatalf("the first req-a: Action = %d", first.Action)
			}
			var during *gateway.Disposition
			h.sink.hook(e.closing, func() {
				if during == nil {
					d := h.admit(requestNamed(writeEnvelope(), "req-a"), []byte(`{}`))
					during = &d
				}
			})
			if err := e.end(h, first); err != nil {
				t.Fatalf("ending the first req-a: %v", err)
			}
			if during == nil {
				t.Fatal("no admission ran while the closing record was appended; the case examines nothing")
			}
			expectRefusedAsOpen(t, *during)

			second := h.admit(requestNamed(writeEnvelope(), "req-a"), []byte(`{}`))
			if second.Action != core.Execute {
				t.Fatalf("req-a after its closing record: Action = %d, codes %v", second.Action, second.Decision.GetReasonCodes())
			}
			if err := h.p.Close(context.Background(), second, []byte(`{}`), result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)); err != nil {
				t.Fatalf("Close of the second req-a: %v", err)
			}
			lines := stored(t, h)
			expectKinds(t, kindsOfLines(lines), []controlv1.EventKind{
				kindProposed, kindDecided, kindStarted, e.closing, kindProposed, kindDecided, kindStarted, kindCompleted,
			})
			expectLinked(t, lines)
		})
	}
}

// forgetWatch is a hold journal that runs run once, the first time the entry
// of id is forgotten, before it is.
type forgetWatch struct {
	gateway.HoldJournal

	mu  sync.Mutex
	id  string
	run func()
}

func (w *forgetWatch) Forget(ctx context.Context, requestID string) error {
	w.mu.Lock()
	run := w.run
	if requestID != w.id {
		run = nil
	}
	if run != nil {
		w.run = nil
	}
	w.mu.Unlock()
	if run != nil {
		run()
	}
	return w.HoldJournal.Forget(ctx, requestID)
}

// arm has w admit a write under req-1 on h while the entry of req-1 is
// forgotten, and returns where that admission's answer lands.
func (w *forgetWatch) arm(h *harness) *[]gateway.Disposition {
	got := &[]gateway.Disposition{}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.id = "req-1"
	w.run = func() { *got = append(*got, h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`))) }
	return got
}

func watching(w *forgetWatch) func(*gateway.Config) {
	return func(cfg *gateway.Config) {
		if w.HoldJournal = cfg.Journal; w.HoldJournal == nil {
			w.HoldJournal = &gateway.MemoryHoldJournal{}
		}
		cfg.Journal = w
	}
}

// forgetSites are the paths that end a trail and forget its journal entry;
// each arms w on the request id it will forget and ends that trail.
var forgetSites = []struct {
	name string
	run  func(t *testing.T, w *forgetWatch) *[]gateway.Disposition
}{
	{"a close", func(t *testing.T, w *forgetWatch) *[]gateway.Disposition { return endExecution(t, w, 0) }},
	{"an abort", func(t *testing.T, w *forgetWatch) *[]gateway.Disposition { return endExecution(t, w, 1) }},
	{"an abandon", func(t *testing.T, w *forgetWatch) *[]gateway.Disposition { return endExecution(t, w, 2) }},
	{"a resume that lapsed while it started", func(t *testing.T, w *forgetWatch) *[]gateway.Disposition {
		r := lapsingUnder(t, snapshot(t, approveRefunds), watching(w))
		got := w.arm(r.harness)
		r.sink.hook(kindStarted, func() { r.clock.set(base().Add(lapseTTL)) })
		r.admit(retry(t, "req-2"), refundArgs())
		return got
	}},
	{"a resume blocked before it started", func(t *testing.T, w *forgetWatch) *[]gateway.Disposition {
		h := build(t, modeEnforce, snapshot(t, allowWrites, approveRefunds), watching(w), func(c *gateway.Config) { c.MaxOpen = 1 })
		if err := h.store.Answer(hold(t, h).Pending.ApprovalID, approved, "alice", "", base()); err != nil {
			t.Fatalf("Answer: %v", err)
		}
		if d := h.admit(requestNamed(writeEnvelope(), "req-0"), []byte(`{}`)); d.Action != core.Execute {
			t.Fatalf("req-0: Action = %d", d.Action)
		}
		got := w.arm(h)
		h.admit(retry(t, "req-2"), refundArgs())
		return got
	}},
	{"a hold the store would not keep", func(t *testing.T, w *forgetWatch) *[]gateway.Disposition {
		store := newFakeStore()
		store.holdErr = errStore
		h := build(t, modeEnforce, snapshot(t, allowWrites, approveRefunds), overStore(store), watching(w))
		got := w.arm(h)
		h.admit(refundEnvelope(t, refundArgs()), refundArgs())
		return got
	}},
}

// endExecution hands out the retry that resumes an approved hold of req-1 on
// a plane over w and ends it the way endings[i] does.
func endExecution(t *testing.T, w *forgetWatch, i int) *[]gateway.Disposition {
	t.Helper()
	h, d := resumed(t, nil, watching(w))
	got := w.arm(h)
	if err := endings[i].end(h, d); err != nil {
		t.Fatalf("%s: %v", endings[i].name, err)
	}
	return got
}

// TestATrailForgetsItsEntryBeforeItFreesItsRequestID: on every path that
// ends a trail and forgets its journal entry, the entry is forgotten while
// the request id is still that trail's, so a call admitted under the id at
// that moment is refused as open, and no later chain's entry can be the one
// forgotten.
func TestATrailForgetsItsEntryBeforeItFreesItsRequestID(t *testing.T) {
	for _, site := range forgetSites {
		t.Run(site.name, func(t *testing.T) {
			got := site.run(t, &forgetWatch{})
			if len(*got) != 1 {
				t.Fatalf("%d admission(s) ran while the entry was forgotten, want 1", len(*got))
			}
			expectRefusedAsOpen(t, (*got)[0])
		})
	}
}

// TestAClosingLeavesTheEntryOfTheNextHoldUnderItsRequestID: a hold of req-1
// asked for while the closing record of an earlier req-1 is appended is
// refused as open; asked for after it, it is held, and its journal entry
// stays filed as held.
func TestAClosingLeavesTheEntryOfTheNextHoldUnderItsRequestID(t *testing.T) {
	j := &journalDouble{}
	h := build(t, modeEnforce, snapshot(t, allowWrites, approveRefunds), func(cfg *gateway.Config) { cfg.Journal = j })
	d := h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`))
	if d.Action != core.Execute {
		t.Fatalf("req-1: Action = %d", d.Action)
	}
	var during *gateway.Disposition
	h.sink.hook(kindCompleted, func() {
		if during == nil {
			held := h.admit(refundEnvelope(t, refundArgs()), refundArgs())
			during = &held
		}
	})
	if err := h.p.Close(context.Background(), d, []byte(`{}`), result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if during == nil {
		t.Fatal("no hold was asked for while the closing record was appended; the case examines nothing")
	}
	expectRefusedAsOpen(t, *during)
	hold(t, h)
	if state, kept := j.state("req-1"); !kept || state != gateway.HoldHeld {
		t.Errorf("the entry of the held req-1 is %v, kept %t; want it held", state, kept)
	}
	if s := h.p.Stats(); s.Held != 1 {
		t.Errorf("Stats().Held = %d, want 1", s.Held)
	}
	expectLinked(t, stored(t, h))
}

// TestAHoldTheReconciliationLeftOpenKeepsItsRequestID: a start whose
// reconciliation could not close a lost hold refuses its request id as open,
// writing nothing, so the next start closes that hold on a trail no other
// chain of the id interleaves.
func TestAHoldTheReconciliationLeftOpenKeepsItsRequestID(t *testing.T) {
	snap := snapshot(t, allowWrites, approveRefunds)
	j := &journalDouble{}
	first, _, next := holdLost(t, snap, j)
	j.refuse(false, true)
	if r := next.p.Reconcile(context.Background()); r.Unclosed != 1 || r.Closed != 0 {
		t.Fatalf("the reconciliation with the flip refused = %+v, want one hold left unclosed", r)
	}
	j.refuse(false, false)
	before := len(stored(t, first))
	expectRefusedAsOpen(t, next.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`)))
	if after := len(stored(t, first)); after != before {
		t.Errorf("the refused req-1 wrote %d line(s)", after-before)
	}
	third := lost(t, snap, first, j)
	if r := third.p.Reconcile(context.Background()); r.Closed != 1 || r.Unclosed != 0 {
		t.Fatalf("the next start's reconciliation = %+v, want the hold closed", r)
	}
	lines := stored(t, first)
	expectKinds(t, kindsOfLines(lines), []controlv1.EventKind{
		kindProposed, kindDecided, kindApprovalRequested, kindApprovalExpired, kindBlocked,
	})
	expectLinked(t, lines)
}
