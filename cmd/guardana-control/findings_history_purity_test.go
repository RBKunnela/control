//go:build unix

package main

import (
	"strings"
	"testing"
)

// TestHistoryJudgedUnderTheFloorChangesNothing: history's trust form under a
// roster above the floor, which judges alice's review against it, leaves the
// floor, the roster, the reviews and the findings with every name's bytes,
// mode, modification time, link count and owner as they were.
func TestHistoryJudgedUnderTheFloorChangesNothing(t *testing.T) {
	tr := newSignedReviewTree(t)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	tr.trust.writeRoster(t, 2)
	roots := []string{tr.trust.floor, tr.trust.roster, tr.trust.rootKey, tr.reviews, tr.findings}
	pinTrees(t, roots)
	before := treesState(t, roots)
	status, out := runWithin(t, append([]string{"findings", "history", "--reviews", tr.reviews, "--findings", tr.findings}, tr.judged()...))
	if moved := treeChanges(before, treesState(t, roots)); len(moved) > 0 {
		t.Errorf("history changed what it judged against:\n  %s\noutput:\n%s", strings.Join(moved, "\n  "), out)
	}
	if status != exitOK || !strings.Contains(out, "alice, authenticated now") || !strings.Contains(out, "judged now under serial 2") {
		t.Errorf("history under serial 2 exited %d, want 0 with alice authenticated under serial 2, so it judged nothing:\n%s", status, out)
	}
}
