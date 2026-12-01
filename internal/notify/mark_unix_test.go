//go:build unix

package notify

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/segmentlog"
)

const idD = "fnd-33333333333333333333333333333333"

func (r rig) prune(t *testing.T, through int) {
	t.Helper()
	if _, err := segmentlog.Prune(r.findings, through, findinglog.MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
}

// wantPruned fails unless s counts pruned segments, unread of them past the
// state's mark.
func wantPruned(t *testing.T, what string, s Summary, pruned, unread int) {
	t.Helper()
	if s.Pruned != pruned || s.PrunedUnread != unread {
		t.Errorf("%s: %s; want %d pruned, %d of them unread", what, describe(s), pruned, unread)
	}
}

// markOf is the state's mark, "" when it has none.
func (r rig) markOf(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.state, throughName))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	mustDo(t, err)
	return string(b)
}

// TestAPruneIsUnreadOnlyPastTheMark: a new state counts every pruned segment
// unread; a run marks the last sealed segment it read through, so a prune of
// segments up to it is not unread, and a prune of a segment read only while
// it was live is.
func TestAPruneIsUnreadOnlyPastTheMark(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert), finding(idC, confirmed, alert))
	r.prune(t, 1)
	s := r.run(t, r.options(true))
	wantSummary(t, s, 2, 0, 0, 0)
	wantPruned(t, "a new state over a pruned log", s, 1, 1)
	if got := r.markOf(t); got != "2\n" {
		t.Errorf("the mark after segments 1 and 2 = %q, want 2", got)
	}
	wantPruned(t, "the next run", r.run(t, r.options(false)), 1, 0)
	r.prune(t, 2)
	wantPruned(t, "a prune of a segment read sealed", r.run(t, r.options(false)), 2, 0)
	r.writeSealed(t, finding(idD, confirmed, alert))
	r.prune(t, 3)
	s = r.run(t, r.options(false))
	wantSummary(t, s, 1, 0, 0, 0)
	wantPruned(t, "a prune of a segment read while live", s, 3, 1)
	wantPruned(t, "the run after it", r.run(t, r.options(false)), 3, 0)
}

// TestARunWithAFailedDeliveryLeavesTheMark: a run in which a delivery failed
// marks nothing, so a prune of what it read counts unread to the next run.
func TestARunWithAFailedDeliveryLeavesTheMark(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert), finding(idC, confirmed, alert))
	wantSummary(t, r.run(t, r.options(true, "fail="+idB)), 2, 0, 1, 0)
	if got := r.markOf(t); got != "" {
		t.Errorf("a run with a failed delivery marked %q", got)
	}
	r.prune(t, 1)
	wantPruned(t, "the run after a failed one", r.run(t, r.options(false)), 1, 1)
}

// TestAMarkThisPackageDoesNotWriteIsRefused: a mark that is not a segment
// number above zero, spelt one way and ended by a newline, is damage; a
// state with no mark has read through nothing.
func TestAMarkThisPackageDoesNotWriteIsRefused(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert))
	r.run(t, r.options(true))
	r.prune(t, 1)
	mark := filepath.Join(r.state, throughName)
	for _, body := range []string{"0\n", "01\n", "1", "x\n", "-1\n", "+1\n", strings.Repeat("9", 20) + "\n"} {
		mustDo(t, os.WriteFile(mark, []byte(body), 0o600))
		_, err := Run(t.Context(), r.options(false))
		wantIs(t, "a mark "+strconv.Quote(body), err, ErrState)
	}
	mustDo(t, os.WriteFile(mark, []byte("1\n"), 0o600))
	wantPruned(t, "a mark of 1", r.run(t, r.options(false)), 1, 0)
	mustDo(t, os.Remove(mark))
	wantPruned(t, "a state with no mark", r.run(t, r.options(false)), 1, 1)
}

// TestAnEmptyLogOfSegmentsIsHeldToTheStatesLog: a log of segments with no
// record is still another log to a state bound to one, so its counts never
// reach that state's mark.
func TestAnEmptyLogOfSegmentsIsHeldToTheStatesLog(t *testing.T) {
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	r.run(t, r.options(true))
	o := r.options(false)
	o.FindingsDir = newRig(t).findings
	_, err := Run(t.Context(), o)
	wantIs(t, "an empty log of segments to a state of another", err, ErrOtherLog)
}

// TestAMarkAheadOfTheLogIsRefused: a mark past the log's last sealed segment
// would count a prune of segments the state never read as read, so it is a
// state ahead of its log, refused before any delivery and with or without a
// record; a mark at that segment runs.
func TestAMarkAheadOfTheLogIsRefused(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert))
	r.run(t, r.options(true))
	if got := r.markOf(t); got != "1\n" {
		t.Fatalf("the mark after segment 1 = %q, want 1", got)
	}
	mark := filepath.Join(r.state, throughName)
	mustDo(t, os.WriteFile(mark, []byte("11\n"), 0o600))
	_, err := Run(t.Context(), r.options(false))
	wantIs(t, "a mark of 11 over a log sealed through 1", err, ErrState)
	if !strings.Contains(fmt.Sprint(err), "ahead of its log") || !strings.Contains(fmt.Sprint(err), "init") {
		t.Errorf("the refusal %q names neither the state ahead of its log nor the step", err)
	}
	mustDo(t, os.WriteFile(mark, []byte("1\n"), 0o600))
	wantSummary(t, r.run(t, r.options(false)), 0, 2, 0, 0)
	before := r.received(t)
	r.writeSealed(t, finding(idC, confirmed, alert), finding(idD, confirmed, alert))
	r.prune(t, 3)
	mustDo(t, os.WriteFile(mark, []byte("13\n"), 0o600))
	_, err = Run(t.Context(), r.options(false))
	wantIs(t, "a mark of 13 over a log sealed through 3", err, ErrState)
	if got := r.received(t); got != before {
		t.Errorf("a run refused for its mark delivered %q", strings.TrimPrefix(got, before))
	}
	mustDo(t, os.WriteFile(mark, []byte("3\n"), 0o600))
	wantPruned(t, "a mark at the last sealed segment", r.run(t, r.options(false)), 3, 0)

	empty := newRig(t)
	empty.run(t, empty.options(true))
	mustDo(t, os.WriteFile(filepath.Join(empty.state, throughName), []byte("10\n"), 0o600))
	_, err = Run(t.Context(), empty.options(false))
	wantIs(t, "a mark of 10 over an empty log", err, ErrState)
}

// TestAnotherLogIsNamedBeforeTheMark: a state run over another log that
// holds records and is sealed through less than the state's mark is refused
// as another log, never as a state ahead of it.
func TestAnotherLogIsNamedBeforeTheMark(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert))
	r.run(t, r.options(true))
	other := newRig(t)
	other.write(t, finding(idC, confirmed, alert))
	o := r.options(false)
	o.FindingsDir = other.findings
	_, err := Run(t.Context(), o)
	wantIs(t, "a state marked through 1 over another log sealed through none", err, ErrOtherLog)
	if errors.Is(err, ErrState) {
		t.Errorf("the refusal %q is also a damaged state", err)
	}
}

// TestASingleFileUnderAMarkedStateIsAnotherLog: only a log of segments
// leaves a mark, so a state marked over one and run over a single-file log
// is refused as another log, never as a state ahead of it, records or none.
func TestASingleFileUnderAMarkedStateIsAnotherLog(t *testing.T) {
	r := newRig(t)
	r.writeSealed(t, finding(idA, confirmed, alert), finding(idB, confirmed, alert))
	r.run(t, r.options(true))
	if got := r.markOf(t); got != "1\n" {
		t.Fatalf("the mark after segment 1 = %q, want 1", got)
	}
	before := r.received(t)
	for _, records := range []bool{true, false} {
		single := ownerDir(t)
		if records {
			writeSingle(t, single, idC)
		} else {
			mustDo(t, os.WriteFile(filepath.Join(single, findinglog.FileName), nil, 0o600))
		}
		o := r.options(false)
		o.FindingsDir = single
		_, err := Run(t.Context(), o)
		wantIs(t, fmt.Sprintf("a state marked through 1 over a single-file log, records %v", records), err, ErrOtherLog)
		if errors.Is(err, ErrState) {
			t.Errorf("the refusal %q is also a damaged state", err)
		}
	}
	if got := r.received(t); got != before {
		t.Errorf("a run refused as another log delivered %q", strings.TrimPrefix(got, before))
	}
}

// TestAnEmptySingleFileUnderAStateBoundToALogIsAnotherLog: a state that
// delivered from a log of segments it never marked names that log, so a
// single-file log with no line to name it is another log; a new state over
// that empty file runs, delivering nothing.
func TestAnEmptySingleFileUnderAStateBoundToALogIsAnotherLog(t *testing.T) {
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	wantSummary(t, r.run(t, r.options(true)), 1, 0, 0, 0)
	if got := r.markOf(t); got != "" {
		t.Fatalf("the mark of a log no segment of which is sealed = %q, want none", got)
	}
	before := r.received(t)
	empty := ownerDir(t)
	mustDo(t, os.WriteFile(filepath.Join(empty, findinglog.FileName), nil, 0o600))
	o := r.options(false)
	o.FindingsDir = empty
	_, err := Run(t.Context(), o)
	wantIs(t, "a state bound to a log of segments over an empty single-file log", err, ErrOtherLog)
	if got := r.received(t); got != before {
		t.Errorf("a run refused as another log delivered %q", strings.TrimPrefix(got, before))
	}
	fresh := rig{findings: empty, state: ownerDir(t), record: t.TempDir()}
	wantSummary(t, fresh.run(t, fresh.options(true)), 0, 0, 0, 0)
}
