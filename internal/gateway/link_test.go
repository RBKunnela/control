package gateway_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/gateway"
)

// linkTo is the link to a stored line as ADR-0096 spells it, computed here
// rather than taken from the code under test.
func linkTo(line []byte) string {
	sum := sha256.Sum256(line)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// storedLine is one line a sink kept and the event it holds.
type storedLine struct {
	raw   []byte
	event *controlv1.Event
}

// stored is every line h's sink kept, in order.
func stored(t *testing.T, h *harness) []storedLine {
	t.Helper()
	var out []storedLine
	for _, raw := range h.sink.kept.Lines() {
		line, err := evidence.ParseLine(raw)
		if err != nil {
			t.Fatalf("the sink holds a line that does not read: %v", err)
		}
		out = append(out, storedLine{raw: raw, event: line.Event()})
	}
	return out
}

// expectLinked holds the stored lines to the link rule. The lines of one
// tenant, project and request form chains, each opened by an ACTION_PROPOSED
// that names no line by id or by digest; every other line names the line
// stored before it on its chain by both, but a line whose index is in
// unlinked, the first a plane writes after a hold journal entry from before
// the link, which names it by id alone. It returns the lines of each request.
func expectLinked(t *testing.T, lines []storedLine, unlinked ...int) map[string]int {
	t.Helper()
	last := map[[3]string]storedLine{}
	counts := map[string]int{}
	for i, l := range lines {
		ev := l.event
		key := [3]string{ev.GetTenantId(), ev.GetProjectId(), ev.GetRequestId()}
		counts[ev.GetRequestId()]++
		prev, onChain := last[key]
		last[key] = l
		wantID, wantLink := "", ""
		switch {
		case ev.GetKind() == kindProposed:
		case !onChain:
			t.Errorf("line %d, %s %s of %s, stands on no chain", i, ev.GetEventId(), ev.GetKind(), ev.GetRequestId())
			continue
		case slices.Contains(unlinked, i):
			wantID = prev.event.GetEventId()
		default:
			wantID, wantLink = prev.event.GetEventId(), linkTo(prev.raw)
		}
		if got := ev.GetPrevEventId(); got != wantID {
			t.Errorf("line %d, %s %s of %s, names %q, want %q", i, ev.GetEventId(), ev.GetKind(), ev.GetRequestId(), got, wantID)
		}
		if got := ev.GetPrevEventDigest(); got != wantLink {
			t.Errorf("line %d, %s %s of %s, links to %q, want %q", i, ev.GetEventId(), ev.GetKind(), ev.GetRequestId(), got, wantLink)
		}
	}
	return counts
}

// TestEveryLineLinksToTheLineBeforeItOnItsOwnRequest: three requests whose
// lines interleave on one plane, and a fourth held and resumed in between,
// each link only to the lines of their own request.
func TestEveryLineLinksToTheLineBeforeItOnItsOwnRequest(t *testing.T) {
	h := build(t, modeEnforce, snapshot(t, allowWrites, approveRefunds))
	held := hold(t, h)
	var runs []gateway.Disposition
	for _, id := range []string{"req-a", "req-b", "req-c"} {
		d := h.admit(requestNamed(writeEnvelope(), id), []byte(`{}`))
		if d.Action != core.Execute {
			t.Fatalf("%s: Action = %d", id, d.Action)
		}
		runs = append(runs, d)
	}
	if err := h.store.Answer(held.Pending.ApprovalID, approved, "alice", "", base().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	h.clock.set(base().Add(2 * time.Minute))
	resumed := h.admit(retry(t, "req-2"), refundArgs())
	if resumed.Action != core.Execute {
		t.Fatalf("the approved retry: Action = %d", resumed.Action)
	}
	ok := result(controlv1.ResultStatus_RESULT_STATUS_SUCCESS)
	for _, i := range []int{2, 0, 1} {
		if err := h.p.Close(context.Background(), runs[i], []byte(`{}`), ok); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
	if err := h.p.Close(context.Background(), resumed, resumed.AuthorizedArgs, ok); err != nil {
		t.Fatalf("Close: %v", err)
	}
	counts := expectLinked(t, stored(t, h))
	want := map[string]int{"req-1": 6, "req-a": 4, "req-b": 4, "req-c": 4}
	for id, n := range want {
		if counts[id] != n {
			t.Errorf("%s holds %d lines, want %d: %v", id, counts[id], n, counts)
		}
	}
}

// TestAHoldLostToARestartGoesOnFromItsLastLine: the journal keeps the digest
// of the held trail's APPROVAL_REQUESTED line, and the plane that closes the
// trail after a restart links its first line to that line.
func TestAHoldLostToARestartGoesOnFromItsLastLine(t *testing.T) {
	j := &journalDouble{}
	first, pending, next := holdLost(t, snapshot(t, approveRefunds), j)
	lines := stored(t, first)
	requested := lines[len(lines)-1]
	if requested.event.GetKind() != kindApprovalRequested {
		t.Fatalf("the last stored line is %s", requested.event.GetKind())
	}
	entry := j.Entries()["req-1"]
	if entry.SchemaVersion != "1.1" || entry.LastLineDigest != linkTo(requested.raw) || entry.LastEventID != requested.event.GetEventId() {
		t.Fatalf("the journal keeps %s at %q, %q; want 1.1 at the APPROVAL_REQUESTED line", entry.SchemaVersion, entry.LastEventID, entry.LastLineDigest)
	}
	if err := first.store.Answer(pending.Pending.ApprovalID, approved, "alice", "", base()); err != nil {
		t.Fatal(err)
	}
	if r := next.p.Reconcile(context.Background()); r.Closed != 1 {
		t.Fatalf("Reconcile = %+v", r)
	}
	lines = stored(t, first)
	expectLinked(t, lines)
	closing := lines[len(lines)-2:]
	if closing[0].event.GetKind() != kindApprovalDecided || closing[1].event.GetKind() != kindBlocked ||
		closing[0].event.GetPrevEventDigest() != entry.LastLineDigest {
		t.Errorf("the restarted plane closed the trail with %s, %s linked to %q", closing[0].event.GetKind(), closing[1].event.GetKind(), closing[0].event.GetPrevEventDigest())
	}
}

// TestAnEntryBeforeTheLinkGoesOnWithAnEmptyLink: an entry a plane before the
// link filed has no digest, so the line that closes its trail links to
// nothing and the one after it to that line.
func TestAnEntryBeforeTheLinkGoesOnWithAnEmptyLink(t *testing.T) {
	j := &journalDouble{beforeTheLink: true}
	first, _, next := holdLost(t, snapshot(t, approveRefunds), j)
	if entry := j.Entries()["req-1"]; entry.SchemaVersion != "1.0" || entry.LastLineDigest != "" {
		t.Fatalf("the journal keeps %+v; want an entry as a plane before the link filed it", entry)
	}
	before := len(stored(t, first))
	if r := next.p.Reconcile(context.Background()); r.Closed != 1 {
		t.Fatalf("Reconcile = %+v", r)
	}
	lines := stored(t, first)
	if len(lines) != before+2 {
		t.Fatalf("the close wrote %d lines, want 2", len(lines)-before)
	}
	closing := lines[before:]
	if got := closing[0].event.GetPrevEventDigest(); got != "" {
		t.Errorf("the first line after a 1.0 entry links to %q, want nothing", got)
	}
	if got := closing[1].event.GetPrevEventDigest(); got != linkTo(closing[0].raw) {
		t.Errorf("the line after it links to %q, want %q", got, linkTo(closing[0].raw))
	}
	expectLinked(t, lines, before)
}

// TestAHoldLostToARestartCountsOnInItsChain: the journal keeps the digest of
// the held trail's ACTION_PROPOSED line and its three events, and the lines
// that close the trail after a restart stand at 4 and 5 of that chain; an
// entry from before the count leaves those lines in no chain.
func TestAHoldLostToARestartCountsOnInItsChain(t *testing.T) {
	j := &journalDouble{}
	first, _, next := holdLost(t, snapshot(t, approveRefunds), j)
	proposal := stored(t, first)[0]
	entry := j.Entries()["req-1"]
	if entry.ChainStartDigest != linkTo(proposal.raw) || entry.EventCount != 3 {
		t.Fatalf("the journal keeps chain %q at %d events; want the proposal's line at 3", entry.ChainStartDigest, entry.EventCount)
	}
	if r := next.p.Reconcile(context.Background()); r.Closed != 1 {
		t.Fatalf("Reconcile = %+v", r)
	}
	kept := first.sink.kept.Kept()
	for i, line := range kept[len(kept)-2:] {
		if line.ChainStart() != linkTo(proposal.raw) || line.Position() != uint64(4+i) {
			t.Errorf("closing line %d stands in chain %q at %d, want the proposal's at %d", i, line.ChainStart(), line.Position(), 4+i)
		}
	}

	old := &journalDouble{beforeTheLink: true}
	h, _, after := holdLost(t, snapshot(t, approveRefunds), old)
	if r := after.p.Reconcile(context.Background()); r.Closed != 1 {
		t.Fatalf("Reconcile = %+v", r)
	}
	kept = h.sink.kept.Kept()
	for i, line := range kept[len(kept)-2:] {
		if line.ChainStart() != "" || line.Position() != 0 {
			t.Errorf("closing line %d after a 1.0 entry stands in chain %q at %d", i, line.ChainStart(), line.Position())
		}
	}
}
