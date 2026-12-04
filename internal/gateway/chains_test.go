package gateway_test

import (
	"context"
	"testing"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/gateway"
)

// admitAndClose admits a write under req-a and closes it as a success.
func admitAndClose(t *testing.T, h *harness) {
	t.Helper()
	d := h.admit(requestNamed(writeEnvelope(), "req-a"), []byte(`{}`))
	if d.Action != core.Execute {
		t.Fatalf("req-a: Action = %d", d.Action)
	}
	if err := h.p.Close(context.Background(), d, []byte(`{}`), result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestARequestIDUsedAgainOpensAChainOfItsOwn: a request id admitted again
// after its trail closed starts a second chain, whose ACTION_PROPOSED names
// no line by id or by digest, and whose every later line names the line
// before it in that chain.
func TestARequestIDUsedAgainOpensAChainOfItsOwn(t *testing.T) {
	h := build(t, modeEnforce, snapshot(t, allowWrites))
	admitAndClose(t, h)
	admitAndClose(t, h)
	lines := stored(t, h)
	expectKinds(t, kindsOfLines(lines), []controlv1.EventKind{
		kindProposed, kindDecided, kindStarted, kindCompleted, kindProposed, kindDecided, kindStarted, kindCompleted,
	})
	if len(lines) != 8 {
		t.Fatalf("the sink holds %d lines, want 8", len(lines))
	}
	for _, i := range []int{0, 4} {
		if ev := lines[i].event; ev.GetPrevEventId() != "" || ev.GetPrevEventDigest() != "" {
			t.Errorf("line %d, ACTION_PROPOSED, names %q, %q; want a chain's opener, naming nothing", i, ev.GetPrevEventId(), ev.GetPrevEventDigest())
		}
	}
	for _, i := range []int{1, 2, 3, 5, 6, 7} {
		ev, prev := lines[i].event, lines[i-1]
		if ev.GetPrevEventId() != prev.event.GetEventId() || ev.GetPrevEventDigest() != linkTo(prev.raw) {
			t.Errorf("line %d, %s, names %q, %q; want line %d, %q, %q",
				i, ev.GetKind(), ev.GetPrevEventId(), ev.GetPrevEventDigest(), i-1, prev.event.GetEventId(), linkTo(prev.raw))
		}
	}
	if counts := expectLinked(t, lines); counts["req-a"] != 8 {
		t.Errorf("req-a holds %d lines, want 8", counts["req-a"])
	}
}

// TestTheExpiryCloseGoesOnFromTheHoldsLastLine: the sweep that closes an
// expired hold links APPROVAL_EXPIRED to the hold's APPROVAL_REQUESTED line,
// by id and by digest, and ACTION_BLOCKED to APPROVAL_EXPIRED.
func TestTheExpiryCloseGoesOnFromTheHoldsLastLine(t *testing.T) {
	h := build(t, modeEnforce, snapshot(t, approveRefunds))
	hold(t, h)
	h.clock.set(base().Add(10 * time.Minute))
	sweepBy(h, "req-read")
	var trail []storedLine
	for _, l := range stored(t, h) {
		if l.event.GetRequestId() == "req-1" {
			trail = append(trail, l)
		}
	}
	expectKinds(t, kindsOfLines(trail), []controlv1.EventKind{kindProposed, kindDecided, kindApprovalRequested, kindApprovalExpired, kindBlocked})
	if len(trail) != 5 {
		t.Fatalf("req-1 holds %d lines, want 5", len(trail))
	}
	requested, expired, blocked := trail[2], trail[3], trail[4]
	if expired.event.GetPrevEventId() != requested.event.GetEventId() || expired.event.GetPrevEventDigest() != linkTo(requested.raw) {
		t.Errorf("APPROVAL_EXPIRED names %q, %q; want the APPROVAL_REQUESTED line, %q, %q",
			expired.event.GetPrevEventId(), expired.event.GetPrevEventDigest(), requested.event.GetEventId(), linkTo(requested.raw))
	}
	if blocked.event.GetPrevEventDigest() != linkTo(expired.raw) {
		t.Errorf("ACTION_BLOCKED links to %q, want the APPROVAL_EXPIRED line, %q", blocked.event.GetPrevEventDigest(), linkTo(expired.raw))
	}
	expectLinked(t, stored(t, h))
}

// chainPath drives one way the plane writes a trail and returns the plane
// whose sink holds the lines, and the indexes of the lines that may name the
// line before them by id alone.
type chainPath struct {
	name string
	want []controlv1.EventKind
	run  func(t *testing.T) (*harness, []int)
}

// chainPaths are the plane's ways of writing a trail: every caller of the
// reservation that opens one, and every close of a trail no call holds open.
var chainPaths = []chainPath{
	{"admitted and closed", []controlv1.EventKind{kindProposed, kindDecided, kindStarted, kindCompleted},
		func(t *testing.T) (*harness, []int) {
			h := build(t, modeEnforce, snapshot(t, allowWrites))
			admitAndClose(t, h)
			return h, nil
		}},
	{"blocked by the policy", []controlv1.EventKind{kindProposed, kindDecided, kindBlocked},
		func(t *testing.T) (*harness, []int) {
			h := build(t, modeEnforce, snapshot(t, denyWrites))
			h.admit(writeEnvelope(), []byte(`{}`))
			return h, nil
		}},
	{"aborted", []controlv1.EventKind{kindProposed, kindDecided, kindStarted, kindFailed},
		func(t *testing.T) (*harness, []int) {
			h := build(t, modeEnforce, snapshot(t, allowWrites))
			d := h.admit(writeEnvelope(), []byte(`{}`))
			if err := h.p.Abort(context.Background(), d, gateway.AbortUnroutable); err != nil {
				t.Fatalf("Abort: %v", err)
			}
			return h, nil
		}},
	{"abandoned", []controlv1.EventKind{kindProposed, kindDecided, kindStarted, kindFailed},
		func(t *testing.T) (*harness, []int) {
			h := build(t, modeEnforce, snapshot(t, allowWrites))
			d := h.admit(writeEnvelope(), []byte(`{}`))
			if err := h.p.Abandon(context.Background(), d); err != nil {
				t.Fatalf("Abandon: %v", err)
			}
			return h, nil
		}},
	{"held, approved and closed, then refused as used", []controlv1.EventKind{
		kindProposed, kindDecided, kindApprovalRequested, kindApprovalDecided, kindStarted, kindCompleted,
		kindProposed, kindDecided, kindBlocked,
	}, func(t *testing.T) (*harness, []int) {
		h := build(t, modeEnforce, snapshot(t, approveRefunds))
		first := hold(t, h)
		answer(t, h, first, approved)
		run := h.admit(retry(t, "req-2"), refundArgs())
		if err := h.p.Close(context.Background(), run, run.AuthorizedArgs, result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)); err != nil {
			t.Fatalf("Close: %v", err)
		}
		h.admit(retry(t, "req-3"), refundArgs())
		return h, nil
	}},
	{"held and rejected", []controlv1.EventKind{kindProposed, kindDecided, kindApprovalRequested, kindApprovalDecided, kindBlocked},
		func(t *testing.T) (*harness, []int) {
			h := build(t, modeEnforce, snapshot(t, approveRefunds))
			first := hold(t, h)
			answer(t, h, first, rejected)
			h.admit(retry(t, "req-2"), refundArgs())
			return h, nil
		}},
	{"held and lapsed while it started", []controlv1.EventKind{
		kindProposed, kindDecided, kindApprovalRequested, kindApprovalDecided, kindStarted, kindFailed,
	}, func(t *testing.T) (*harness, []int) {
		r := lapsing(t)
		r.sink.hook(kindStarted, func() { r.clock.set(base().Add(lapseTTL)) })
		r.admit(retry(t, "req-2"), refundArgs())
		return r.harness, nil
	}},
	{"held past its expiry and swept", []controlv1.EventKind{
		kindProposed, kindDecided, kindApprovalRequested, kindApprovalExpired, kindBlocked,
		kindProposed, kindDecided, kindBlocked,
	}, func(t *testing.T) (*harness, []int) {
		h := build(t, modeEnforce, snapshot(t, approveRefunds))
		hold(t, h)
		h.clock.set(base().Add(10 * time.Minute))
		sweepBy(h, "req-read")
		return h, nil
	}},
	{"held, lost to a restart and reconciled", []controlv1.EventKind{
		kindProposed, kindDecided, kindApprovalRequested, kindApprovalDecided, kindBlocked,
	}, func(t *testing.T) (*harness, []int) {
		first, pending, next := holdLost(t, snapshot(t, approveRefunds), &journalDouble{})
		answer(t, first, pending, approved)
		next.p.Reconcile(context.Background())
		return first, nil
	}},
	{"held under an entry from before the link and reconciled", []controlv1.EventKind{
		kindProposed, kindDecided, kindApprovalRequested, kindApprovalExpired, kindBlocked,
	}, func(t *testing.T) (*harness, []int) {
		first, _, next := holdLost(t, snapshot(t, approveRefunds), &journalDouble{beforeTheLink: true})
		next.p.Reconcile(context.Background())
		return first, []int{3}
	}},
	{"one request id admitted twice", []controlv1.EventKind{
		kindProposed, kindDecided, kindStarted, kindCompleted, kindProposed, kindDecided, kindStarted, kindCompleted,
	}, func(t *testing.T) (*harness, []int) {
		h := build(t, modeEnforce, snapshot(t, allowWrites))
		admitAndClose(t, h)
		admitAndClose(t, h)
		return h, nil
	}},
}

// TestNoLineButAChainsOpenerGoesUnlinked: on every way the plane writes a
// trail, a line names no line before it only where it opens a chain, or
// where it is the first after a hold journal entry from before the link.
func TestNoLineButAChainsOpenerGoesUnlinked(t *testing.T) {
	for _, path := range chainPaths {
		t.Run(path.name, func(t *testing.T) {
			h, unlinked := path.run(t)
			lines := stored(t, h)
			expectKinds(t, kindsOfLines(lines), path.want)
			expectLinked(t, lines, unlinked...)
		})
	}
}

// answer gives the approval d is pending on the state an approver chose, a
// minute after base.
func answer(t *testing.T, h *harness, d gateway.Disposition, state controlv1.ApprovalState) {
	t.Helper()
	if err := h.store.Answer(d.Pending.ApprovalID, state, "alice", "", base().Add(time.Minute)); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	h.clock.set(base().Add(2 * time.Minute))
}

func kindsOfLines(lines []storedLine) []controlv1.EventKind {
	out := make([]controlv1.EventKind, len(lines))
	for i, l := range lines {
		out[i] = l.event.GetKind()
	}
	return out
}
