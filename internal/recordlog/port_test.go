package recordlog

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/guardana/control/internal/brand"
)

// TestAHoldingOfUnknownIsNeverFree: only the held and the free state answer
// without an error; the zero value, and any value outside the three, is
// ErrHoldingUnknown and never reads as free.
func TestAHoldingOfUnknownIsNeverFree(t *testing.T) {
	var zero Holding
	for _, h := range []Holding{zero, HoldingUnknown, Holding(3), Holding(255)} {
		held, err := h.Held()
		if !errors.Is(err, ErrHoldingUnknown) || held {
			t.Errorf("holding %d (%s) = %v, %v; want ErrHoldingUnknown", h, h, held, err)
		}
		if h.String() != "unknown" {
			t.Errorf("holding %d is named %q", h, h)
		}
	}
	if held, err := HoldingHeld.Held(); err != nil || !held {
		t.Errorf("HoldingHeld = %v, %v; want held", held, err)
	}
	if held, err := HoldingFree.Held(); err != nil || held {
		t.Errorf("HoldingFree = %v, %v; want free", held, err)
	}
}

// TestAnAnswerNamesASegmentOnlyWhenItKnowsOne: the zero answer and one found
// of no state are unknown, name no segment and say why; one found names its
// segment and its state.
func TestAnAnswerNamesASegmentOnlyWhenItKnowsOne(t *testing.T) {
	seg := Segment{Seq: 2, State: StateSealed, Lines: 1, Bytes: 4, File: "two"}
	for name, a := range map[string]SegmentAnswer{
		"zero": {}, "not found": NotFound("gone"), "found of no state": Found(Segment{Seq: 2, File: "two"}),
	} {
		if a.State() != StateUnknown || a.Segment() != (Segment{}) || a.Cause() == "" {
			t.Errorf("%s: state %s, segment %+v, cause %q", name, a.State(), a.Segment(), a.Cause())
		}
	}
	if a := Found(seg); a.State() != StateSealed || a.Segment() != seg {
		t.Errorf("found: %s, %+v", a.State(), a.Segment())
	}
	if NotFound("gone").Cause() != "gone" {
		t.Error("a cause given is not the one said")
	}
}

// TestASegmentKeyIsItsNumberAndFirstLine: the key is the SHA-256 of the
// segments format name, the number and the first line's digest, as cursors
// already name segments.
func TestASegmentKeyIsItsNumberAndFirstLine(t *testing.T) {
	first := Digest(sha256.Sum256([]byte("aaa\n")))
	want := sha256.Sum256(append([]byte(brand.OTelNamespace+".segments/12/"), first[:]...))
	if got := SegmentKey(12, first); got != want {
		t.Errorf("SegmentKey(12, aaa) = %x, want %x", got, want)
	}
	if SegmentKey(1, first) == SegmentKey(11, first) || SegmentKey(1, first) == SegmentKey(1, Digest{}) {
		t.Error("two segments share a key")
	}
}

// TestManifestCountsSealedAndPrunedApart: the counts take the state of each
// segment named, and nothing of the live one.
func TestManifestCountsSealedAndPrunedApart(t *testing.T) {
	m := Manifest{Dropped: 4, Live: Segment{State: StateLive, Lines: 3}, Segments: []Segment{
		{State: StatePruned}, {State: StatePruned}, {State: StateSealed}, {State: StateSealed}, {State: StateSealed},
	}}
	if sealed, pruned := m.Counts(); sealed != 3 || pruned != 2 {
		t.Errorf("Counts = %d sealed, %d pruned; want 3 and 2", sealed, pruned)
	}
}
