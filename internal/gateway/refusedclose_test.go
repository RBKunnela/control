package gateway_test

import (
	"context"
	"errors"
	"testing"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/gateway"
)

// resumed hands out the retry that resumes an approved hold of req-1, on a
// plane over j: an execution whose trail is the held one.
func resumed(t *testing.T, j gateway.HoldJournal, mut ...func(*gateway.Config)) (*harness, gateway.Disposition) {
	t.Helper()
	h := build(t, modeEnforce, snapshot(t, allowWrites, approveRefunds), append([]func(*gateway.Config){func(cfg *gateway.Config) { cfg.Journal = j }}, mut...)...)
	if err := h.store.Answer(hold(t, h).Pending.ApprovalID, approved, "alice", "", base()); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	d := h.admit(retry(t, "req-2"), refundArgs())
	if d.Action != core.Execute {
		t.Fatalf("the retry: Action = %d, codes %v", d.Action, d.Decision.GetReasonCodes())
	}
	return h, d
}

// endRefused ends d while the sink refuses its closing record, and requires
// the refusal to be reported; the sink takes every kind again afterwards.
func endRefused(t *testing.T, h *harness, d gateway.Disposition, i int) {
	t.Helper()
	h.sink.refuseKind(endings[i].closing)
	if err := endings[i].end(h, d); !errors.Is(err, gateway.ErrNotRecorded) {
		t.Fatalf("%s whose closing record the sink refused: %v, want ErrNotRecorded", endings[i].name, err)
	}
	h.sink.accept()
	lift(t, h)
}

// lift has a write under req-9 recorded, which ends the halt a refused
// closing record sets, and ends it if it was handed out.
func lift(t *testing.T, h *harness) {
	t.Helper()
	d := h.admit(requestNamed(writeEnvelope(), "req-9"), []byte(`{}`))
	if d.Action == core.Execute {
		if err := h.p.Close(context.Background(), d, []byte(`{}`), result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)); err != nil {
			t.Fatalf("Close of req-9: %v", err)
		}
	}
	if s := h.p.Stats(); s.SinkHalted {
		t.Fatal("the plane is still halted after req-9 was recorded; the case examines nothing")
	}
}

// TestARefusedClosingRecordFreesTheIDOfAnExecutionNoHoldStoodOn: an
// execution that resumed no hold frees its request id when its closing
// record is refused, as when it is appended, so the id is admitted again
// once the sink takes records.
func TestARefusedClosingRecordFreesTheIDOfAnExecutionNoHoldStoodOn(t *testing.T) {
	for i, e := range endings {
		t.Run(e.name, func(t *testing.T) {
			h := build(t, modeEnforce, snapshot(t, allowWrites))
			d := h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`))
			if d.Action != core.Execute {
				t.Fatalf("req-1: Action = %d", d.Action)
			}
			endRefused(t, h, d, i)
			again := h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`))
			if again.Action != core.Execute {
				t.Fatalf("req-1 after its refused closing record: Action = %d, codes %v", again.Action, again.Decision.GetReasonCodes())
			}
			if err := h.p.Close(context.Background(), again, []byte(`{}`), result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)); err != nil {
				t.Fatalf("Close of the second req-1: %v", err)
			}
			if s := h.p.Stats(); s.HeldTrailsLeftOpen != 0 {
				t.Errorf("Stats().HeldTrailsLeftOpen = %d, want 0", s.HeldTrailsLeftOpen)
			}
		})
	}
}

// TestARefusedClosingRecordOfAResumedHoldKeepsItsIDAndEntry: an execution
// that resumed a hold and whose closing record is refused leaves its trail
// open, so it keeps its request id and its journal entry and is counted as a
// held trail left open: a later req-1 is refused as open and writes nothing,
// and the entry stays for a later plane to report.
func TestARefusedClosingRecordOfAResumedHoldKeepsItsIDAndEntry(t *testing.T) {
	for i, e := range endings {
		t.Run(e.name, func(t *testing.T) {
			j := &journalDouble{}
			h, d := resumed(t, j)
			endRefused(t, h, d, i)
			expectRefusedAsOpen(t, h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`)))
			expectEntry(t, j, gateway.HoldResuming)
			expectKinds(t, kindsOf(h.trailOf("req-1")), []controlv1.EventKind{
				kindProposed, kindDecided, kindApprovalRequested, kindApprovalDecided, kindStarted,
			})
			if s := h.p.Stats(); s.HeldTrailsLeftOpen != 1 {
				t.Errorf("Stats().HeldTrailsLeftOpen = %d, want 1", s.HeldTrailsLeftOpen)
			}
		})
	}
}

// TestAChainForgetsNoEntryItDidNotFile: a chain that neither held nor resumed
// a hold leaves the journal alone on every path that ends it, so an entry
// filed for its request id by another chain, here one no reconciliation
// reserved, is still there afterwards.
func TestAChainForgetsNoEntryItDidNotFile(t *testing.T) {
	sites := map[string]func(t *testing.T, j gateway.HoldJournal){
		"a close":    func(t *testing.T, j gateway.HoldJournal) { endPlain(t, j, 0) },
		"an abort":   func(t *testing.T, j gateway.HoldJournal) { endPlain(t, j, 1) },
		"an abandon": func(t *testing.T, j gateway.HoldJournal) { endPlain(t, j, 2) },
		"a call blocked before it started": func(t *testing.T, j gateway.HoldJournal) {
			h := build(t, modeEnforce, snapshot(t, allowWrites), journalOf(j), func(c *gateway.Config) { c.MaxOpen = 1 })
			if d := h.admit(requestNamed(writeEnvelope(), "req-0"), []byte(`{}`)); d.Action != core.Execute {
				t.Fatalf("req-0: Action = %d", d.Action)
			}
			expectBlock(t, h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`)), verdictIndeterminate, codeEvidenceUnavailable, gateway.PDPType)
		},
		"a call whose policy lapsed while it started": func(t *testing.T, j gateway.HoldJournal) {
			h := build(t, modeEnforce, snapshot(t, allowReads), journalOf(j))
			h.sink.hook(kindStarted, func() { h.clock.set(base().Add(handOutBudget + time.Second)) })
			expectWithheld(t, h.admit(readEnvelope(), nil))
		},
	}
	for name, site := range sites {
		t.Run(name, func(t *testing.T) {
			j := recorded(t, "req-1")
			site(t, j)
			if got, kept := j.Entries()["req-1"]; !kept || got.State != gateway.HoldHeld {
				t.Errorf("the entry of req-1 is %+v, kept %t; want it kept in held", got, kept)
			}
		})
	}
}

func journalOf(j gateway.HoldJournal) func(*gateway.Config) {
	return func(cfg *gateway.Config) { cfg.Journal = j }
}

// endPlain hands out a write under req-1 on a plane over j and ends it the
// way endings[i] does.
func endPlain(t *testing.T, j gateway.HoldJournal, i int) {
	t.Helper()
	h := build(t, modeEnforce, snapshot(t, allowWrites), journalOf(j))
	d := h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`))
	if d.Action != core.Execute {
		t.Fatalf("req-1: Action = %d", d.Action)
	}
	if err := endings[i].end(h, d); err != nil {
		t.Fatalf("%s: %v", endings[i].name, err)
	}
}

// A resumed hold whose closing record lands frees its id and its entry, so an
// approved call leaves no id reserved behind it.
func TestAResumedHoldWhoseCloseLandsFreesItsIDAndEntry(t *testing.T) {
	for _, e := range endings {
		t.Run(e.name, func(t *testing.T) {
			j := &journalDouble{}
			h, d := resumed(t, j)
			if err := e.end(h, d); err != nil {
				t.Fatalf("%s: %v", e.name, err)
			}
			again := h.admit(requestNamed(writeEnvelope(), "req-1"), []byte(`{}`))
			if again.Action != core.Execute {
				t.Errorf("req-1 after its resumed trail closed: Action = %d, codes %v", again.Action, again.Decision.GetReasonCodes())
			}
			if _, kept := j.state("req-1"); kept {
				t.Error("the entry of req-1 is kept after its closing record landed")
			}
			if s := h.p.Stats(); s.HeldTrailsLeftOpen != 0 {
				t.Errorf("HeldTrailsLeftOpen = %d, want 0", s.HeldTrailsLeftOpen)
			}
		})
	}
}
