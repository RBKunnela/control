package checkpoint_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// pruned is in with its first export marked as following pruned segments.
func pruned(in checkpoint.Input) checkpoint.Input {
	in.Exports[0].PrunedBefore = 1
	return in
}

func TestAPrunedHeadIsPruned(t *testing.T) {
	c := newChain(t, "req-1", "a", 6)
	cps := planeChain(t, keyA, seals(c.seal(2)), seals(c.seal(6)))
	rep := verify(t, pruned(input(c.lines[3:], cps)))
	got := expectVerdict(t, rep, "req-1", checkpoint.Pruned)
	if got.Sealed != 3 || got.Tail != 0 {
		t.Errorf("sealed %d tail %d, want 3 and 0", got.Sealed, got.Tail)
	}
}

func TestAMissingHeadWithNoPruneIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 6)
	rep := verify(t, input(c.lines[3:], planeChain(t, keyA, seals(c.seal(6)))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
}

// TestAMissingHeadOutsideTheFirstSegmentIsTruncated: a prune removes the
// segments before the first exported, so it explains nothing missing before
// a line of a later one.
func TestAMissingHeadOutsideTheFirstSegmentIsTruncated(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 6), newChain(t, "req-2", "b", 2)
	in := pruned(input(d.lines, planeChain(t, keyA, seals(c.seal(6), d.seal(2)))))
	in.Exports[0].EndReached, in.Exports[0].NextCursor = false, "v1:cursor-1"
	in.Exports = append(in.Exports, checkpoint.Export{After: "v1:cursor-1", Source: "seg-2", Events: c.lines[3:], EndReached: true})
	rep := verify(t, in)
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
	expectVerdict(t, rep, "req-2", checkpoint.Verified)
}

// TestADeletionAfterTheEarliestLineIsTruncated: a line of the request before
// the missing events shows they were not pruned.
func TestADeletionAfterTheEarliestLineIsTruncated(t *testing.T) {
	c := newChain(t, "req-1", "a", 6)
	rep := verify(t, pruned(input(cat(c.lines[1:2], c.lines[3:]), planeChain(t, keyA, seals(c.seal(6))))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
}

// TestAnOlderSealInsideThePrunedHeadIsPruned: the walk back from the newest
// seal places the older seal's line, the last one pruned, among the pruned
// events.
func TestAnOlderSealInsideThePrunedHeadIsPruned(t *testing.T) {
	c := newChain(t, "req-1", "a", 6)
	rep := verify(t, pruned(input(c.lines[3:], planeChain(t, keyA, seals(c.seal(3)), seals(c.seal(6))))))
	expectVerdict(t, rep, "req-1", checkpoint.Pruned)
}

// TestAWholeRequestSealedBelowTheLowestPresentCheckpointIsPruned: req-1's
// only seal is in checkpoint 1, and the lowest checkpoint sealing a present
// line is 2.
func TestAWholeRequestSealedBelowTheLowestPresentCheckpointIsPruned(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2)
	in := input(d.lines, planeChain(t, keyA, seals(c.seal(3)), seals(d.seal(2))))
	expectVerdict(t, verify(t, in), "req-1", checkpoint.Truncated)
	rep := verify(t, pruned(in))
	expectVerdict(t, rep, "req-1", checkpoint.Pruned)
	expectVerdict(t, rep, "req-2", checkpoint.Verified)
	expectNoFault(t, rep)
}

// TestAWholeRequestSealedAtOrAboveTheLowestPresentCheckpointIsTruncated:
// a request deleted after the prune point. Sealed in the same checkpoint as
// a present line, or in a later one, it cannot have been pruned.
func TestAWholeRequestSealedAtOrAboveTheLowestPresentCheckpointIsTruncated(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2)
	same := pruned(input(d.lines, planeChain(t, keyA, seals(c.seal(3), d.seal(2)))))
	expectVerdict(t, verify(t, same), "req-1", checkpoint.Truncated)
	later := pruned(input(d.lines, planeChain(t, keyA, seals(d.seal(2)), seals(c.seal(3)))))
	expectVerdict(t, verify(t, later), "req-1", checkpoint.Truncated)
}

// TestAWholeRequestOfAPlaneSealingNoPresentLineIsTruncated: the exports
// hold only a request no checkpoint seals, so nothing shows where the prune
// ended.
func TestAWholeRequestOfAPlaneSealingNoPresentLineIsTruncated(t *testing.T) {
	c, d, e := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2), newChain(t, "req-3", "c", 2)
	rep := verify(t, pruned(input(d.lines, planeChain(t, keyA, seals(c.seal(3)), seals(e.seal(2))))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
	expectVerdict(t, rep, "req-3", checkpoint.Truncated)
	expectVerdict(t, rep, "req-2", checkpoint.Unsealed)
}

// TestAWholeChainBesideALineThatCouldBeItsIsTruncated: req-1 reused, its
// first chain wholly gone and its second's head pruned. The second's first
// present line leads back to no present start, so it could be one of the
// first chain's, and that chain is not judged pruned.
func TestAWholeChainBesideALineThatCouldBeItsIsTruncated(t *testing.T) {
	c, again, d := newChain(t, "req-1", "a", 3), newChain(t, "req-1", "r", 4), newChain(t, "req-2", "b", 2)
	cps := planeChain(t, keyA, seals(c.seal(3)), seals(again.seal(4), d.seal(2)))
	whole := pruned(input(cat(d.lines, again.lines), cps))
	expectVerdict(t, verify(t, whole), "req-1", checkpoint.Pruned)
	headless := pruned(input(cat(again.lines[1:], d.lines), cps))
	expectVerdict(t, verify(t, headless), "req-1", checkpoint.Truncated)
}

func TestARequestTheQueryLeavesOutIsFiltered(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2)
	in := input(d.lines, planeChain(t, keyA, seals(c.seal(3), d.seal(2))))
	in.Exports[0].Filters.Requests = []string{"req-2"}
	rep := verify(t, in)
	expectVerdict(t, rep, "req-1", checkpoint.Filtered)
	expectVerdict(t, rep, "req-2", checkpoint.Verified)

	in.Exports[0].Filters = checkpoint.Filters{Tenants: []string{tenant, "other"}, Projects: []string{project}}
	expectVerdict(t, verify(t, in), "req-1", checkpoint.Truncated)
}

func TestARequestPresentInPartUnderAKindFilterIsFiltered(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	in := input(c.lines[:1], planeChain(t, keyA, seals(c.seal(4))))
	in.Exports[0].Filters.Kinds = []string{"EVENT_KIND_ACTION_PROPOSED"}
	expectVerdict(t, verify(t, in), "req-1", checkpoint.Filtered)

	in.Exports[0].Filters = checkpoint.Filters{Runs: []string{"run-1"}}
	in.Exports[0].Events = c.lines
	expectVerdict(t, verify(t, in), "req-1", checkpoint.Verified)
}

// TestPrecedence: each pair holds the stronger verdict over the weaker.
func TestPrecedence(t *testing.T) {
	c := newChain(t, "req-1", "a", 6)
	sealed := planeChain(t, keyA, seals(c.seal(4)))

	altered := newChain(t, "req-1", "a", 6)
	altered.events[1].RunId = "run-2"
	altered.rewrite(t, 1)
	rep := verify(t, input(altered.lines[:3], sealed))
	expectVerdict(t, rep, "req-1", checkpoint.Altered)

	extra := newChain(t, "req-1", "z", 2)
	rep = verify(t, input(cat(c.lines[:2], extra.lines), sealed))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)

	rep = verify(t, pruned(input(c.lines[2:], sealed)))
	expectVerdict(t, rep, "req-1", checkpoint.Unsealed)
}

func TestEveryVerdictHasAName(t *testing.T) {
	want := map[checkpoint.Verdict]string{checkpoint.Unknown: "unknown", checkpoint.Verified: "verified",
		checkpoint.Altered: "altered", checkpoint.Truncated: "truncated", checkpoint.Unsealed: "unsealed",
		checkpoint.Pruned: "pruned", checkpoint.Filtered: "filtered", checkpoint.Verdict(200): "unknown"}
	for v, name := range want {
		if v.String() != name {
			t.Errorf("verdict %d is %q, want %q", v, v.String(), name)
		}
	}
}

func TestExportsThatDoNotChainAreRefused(t *testing.T) {
	c := newChain(t, "req-1", "a", 2)
	cps := planeChain(t, keyA, seals(c.seal(2)))
	two := func() checkpoint.Input {
		in := input(c.lines[:1], cps)
		in.Exports[0].EndReached, in.Exports[0].NextCursor = false, "v1:c1"
		in.Exports = append(in.Exports, checkpoint.Export{After: "v1:c1", Source: "seg-1", Events: c.lines[1:], EndReached: true})
		return in
	}
	if _, err := checkpoint.Verify(two()); err != nil {
		t.Fatalf("a paged export: %v", err)
	}
	for name, edit := range map[string]func(*checkpoint.Input){
		"none":          func(in *checkpoint.Input) { in.Exports = nil },
		"first after":   func(in *checkpoint.Input) { in.Exports[0].After = "v1:c0" },
		"after":         func(in *checkpoint.Input) { in.Exports[1].After = "v1:c2" },
		"not the end":   func(in *checkpoint.Input) { in.Exports[1].EndReached = false },
		"ended early":   func(in *checkpoint.Input) { in.Exports[0].EndReached = true },
		"other filters": func(in *checkpoint.Input) { in.Exports[1].Filters.Runs = []string{"run-1"} },
		"other tenant":  func(in *checkpoint.Input) { in.Tenant = "other" },
		"no plane":      func(in *checkpoint.Input) { in.Planes = nil },
		"keyless plane": func(in *checkpoint.Input) { in.Planes["plane-a"] = checkpoint.Key{} },
		"query out": func(in *checkpoint.Input) {
			in.Exports[0].Filters.Requests, in.Exports[1].Filters.Requests = []string{"req-9"}, []string{"req-9"}
		},
		"not a line": func(in *checkpoint.Input) { in.Exports[0].Events = [][]byte{[]byte(`{"eventId":`)} },
	} {
		in := two()
		edit(&in)
		if _, err := checkpoint.Verify(in); !errors.Is(err, checkpoint.ErrInput) {
			t.Errorf("%s: %v, want ErrInput", name, err)
		}
	}
}

// TestTheLowestPresentCheckpointIsTheLowest: checkpoints 1 and 3 seal
// present lines, so a request sealed by checkpoint 2 and gone was deleted.
func TestTheLowestPresentCheckpointIsTheLowest(t *testing.T) {
	c, d, e := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2), newChain(t, "req-3", "c", 2)
	rep := verify(t, pruned(input(cat(d.lines, e.lines), planeChain(t, keyA, seals(d.seal(2)), seals(c.seal(3)), seals(e.seal(2))))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
}

// TestAPresentChainStartCountsAsAPresentLine: checkpoint 1's one seal names
// req-2, whose start is present and whose sealed last line is gone; that
// start still places the prune below checkpoint 1.
func TestAPresentChainStartCountsAsAPresentLine(t *testing.T) {
	c, d, e := newChain(t, "req-1", "a", 3), newChain(t, "req-2", "b", 2), newChain(t, "req-3", "c", 2)
	rep := verify(t, pruned(input(cat(d.lines[:1], e.lines), planeChain(t, keyA, seals(d.seal(2)), seals(c.seal(3)), seals(e.seal(2))))))
	expectVerdict(t, rep, "req-1", checkpoint.Truncated)
	expectVerdict(t, rep, "req-2", checkpoint.Truncated)
}

// TestAQueryLeavingOutTheVerifiedScopeIsRefused: such an export holds
// nothing of the trail, so nothing in it can be judged.
func TestAQueryLeavingOutTheVerifiedScopeIsRefused(t *testing.T) {
	c := newChain(t, "req-1", "a", 2)
	cps := planeChain(t, keyA, seals(c.seal(2)))
	for name, f := range map[string]checkpoint.Filters{
		"tenant":  {Tenants: []string{"someone-else"}},
		"project": {Projects: []string{"other", "more"}},
	} {
		in := input(nil, cps)
		in.Exports[0].Filters = f
		_, err := checkpoint.Verify(in)
		if !errors.Is(err, checkpoint.ErrInput) || !strings.Contains(err.Error(), name+" filter") {
			t.Errorf("%s: %v, want ErrInput naming the %s filter", name, err, name)
		}
	}
	in := input(c.lines, cps)
	in.Exports[0].Filters = checkpoint.Filters{Tenants: []string{"someone-else", tenant}, Projects: []string{project}}
	expectVerdict(t, verify(t, in), "req-1", checkpoint.Verified)
}

// TestAKindFilterNamingEveryKindIsNoFilter: it leaves no event out, so a
// deleted request is truncated, not filtered.
func TestAKindFilterNamingEveryKindIsNoFilter(t *testing.T) {
	c, d := newChain(t, "req-1", "a", 2), newChain(t, "req-2", "b", 2)
	in := input(c.lines, planeChain(t, keyA, seals(c.seal(2), d.seal(2))))
	var all []string
	for n, name := range controlv1.EventKind_name {
		if n != 0 {
			all = append(all, name)
		}
	}
	slices.Sort(all)
	in.Exports[0].Filters.Kinds = all
	expectVerdict(t, verify(t, in), "req-2", checkpoint.Truncated)
	in.Exports[0].Filters.Kinds = slices.DeleteFunc(slices.Clone(all), func(k string) bool { return k == "EVENT_KIND_ACTION_FAILED" })
	expectVerdict(t, verify(t, in), "req-2", checkpoint.Filtered)
}

// TestPrecedenceUnderTheQuery: the query explains missing events, never a
// present line no seal covers; and it holds over a prune.
func TestPrecedenceUnderTheQuery(t *testing.T) {
	c := newChain(t, "req-1", "a", 4)
	in := input(c.lines[1:2], planeChain(t, keyA, seals()))
	in.Exports[0].Filters.Kinds = []string{"EVENT_KIND_POLICY_DECIDED"}
	got := expectVerdict(t, verify(t, in), "req-1", checkpoint.Unsealed)
	if got.Tail != 1 {
		t.Errorf("tail %d, want 1", got.Tail)
	}

	g, d := newChain(t, "req-g", "g", 3), newChain(t, "req-2", "b", 2)
	whole := pruned(input(d.lines, planeChain(t, keyA, seals(g.seal(3)), seals(d.seal(2)))))
	expectVerdict(t, verify(t, whole), "req-g", checkpoint.Pruned)
	whole.Exports[0].Filters.Requests = []string{"req-2"}
	expectVerdict(t, verify(t, whole), "req-g", checkpoint.Filtered)
}
