package supervise_test

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/policy/reasons"
	"github.com/guardana/control/internal/supervise"
)

// escaped is an id of n bytes each of which the findings log's JSON spells
// in four, past the bytes a quoted id keeps.
func escaped(n int) string { return strings.Repeat(`"`, n) }

// worstInput is boundInput with every other doubt a rule's why can carry: a
// request in doubt, one whose end was not read, an observation in doubt and a
// span walk cut short, each id escaped, and a plane block of every reason
// code. With brokenWindow the run closes before it opens, so its window is
// unknown and lists nothing.
func worstInput(t *testing.T, long string, brokenWindow bool) supervise.Input {
	t.Helper()
	in := boundInput(t, long)
	if brokenWindow {
		in.Tree[0].Closed, in.Tree[0].ClosedAt = true, in.Tree[0].OpenedAt.Add(-time.Nanosecond)
		in.Run = in.Tree[0]
	}
	longCall := func(req string, at time.Duration) call {
		return call{req: req, tool: "get_order", upstream: "shop", tenant: long, proj: long, at: at}
	}
	x := in.Exports[0]
	doubted := export(longCall(escaped(100), 100*time.Second))
	doubted.Events[1].PrevEventId = "broken"
	unended := cutAfter(export(longCall(escaped(101), 200*time.Second)), escaped(101), 2)
	x.Events = append(append(x.Events, doubted.Events...), unended.Events...)
	for i, code := range reasons.All() {
		c := longCall(fmt.Sprintf("b%02d", i), time.Duration(300+10*i)*time.Second)
		c.outcome = "pause"
		evs := export(c).Events
		evs[len(evs)-1].GetDecision().ReasonCodes = []string{code.ID}
		x.Events = append(x.Events, evs...)
	}
	walked := longCall("w1", 900*time.Second)
	walked.span = spanAt(supervise.MaxWalkSteps)
	x.Events = append(x.Events, export(walked).Events...)
	in.Exports[0] = x

	conflicted := &in.Sources[supervise.MaxEgressSources]
	for _, name := range []string{"get_order", "drop_table"} {
		conflicted.Observations = append(conflicted.Observations,
			ob{id: escaped(100), name: name, span: "9999999999999999", at: 5 * time.Second, source: conflicted.SourceID, tenant: long, proj: long}.obs())
	}
	chained := &in.Sources[supervise.MaxEgressSources+1]
	chained.Observations = append(chained.Observations,
		ob{id: "obs-top", name: "get_order", span: spanAt(0), source: chained.SourceID, tenant: long, proj: long}.obs())
	for i := 1; i <= supervise.MaxWalkSteps; i++ {
		chained.Observations = append(chained.Observations, ob{id: fmt.Sprintf("obs-%d", i), name: "mcp_call", kind: observev1.SubjectKind_SUBJECT_KIND_AGENT,
			span: spanAt(i), parent: spanAt(i - 1), source: chained.SourceID, tenant: long, proj: long}.obs())
	}
	return in
}

// worstDoubts are the lines worstInput puts in a rule's why, keyed by a rule
// that carries each.
func worstDoubts(brokenWindow bool) map[string][]string {
	step := []string{
		`request "\"\"\"`, "observation \"\\\"", "a span walk ran out of steps",
		"and 31 more are in doubt: an import refused a copy",
		"and 31 more are in doubt: its descriptor does not say it reports every call",
		"and 31 more are in doubt: its log holds a write no import report closes",
		"and 31 more are in doubt: segments of their logs were pruned",
		"and 3 more are in doubt: a connection whose caller is the run could not be placed",
		"and 3 more are in doubt: a connection it let through names no run on record",
	}
	if brokenWindow {
		step = append(step, "and 3 more are in doubt: the run's window is unknown")
	}
	return map[string][]string{
		supervise.RuleStepOutsideProcedure: step,
		"REPEATED_DENIAL":                  {`request "\"\"\"`, "is in doubt: its end was not read"},
	}
}

// maxCounts sets every count the report carries to its largest, a left-out
// count for every reason the reader gives, and checks first that each egress
// source of the bound lists as many connections as a report keeps. A source
// that lists none attributed none, as the findings log holds.
func maxCounts(t *testing.T, r *findingv1alpha1.SuperviseReport, listing bool) {
	t.Helper()
	const most = math.MaxUint64
	if len(r.GetEgress()) != supervise.MaxEgressSources {
		t.Fatalf("the report names %d egress sources", len(r.GetEgress()))
	}
	for _, e := range r.GetEgress() {
		want := 0
		if listing {
			want = supervise.MaxListedConnections
		}
		if len(e.GetConnections()) != want {
			t.Fatalf("egress source lists %d connections, want %d", len(e.GetConnections()), want)
		}
		e.Attributed, e.OutsideWindow, e.UnknownRun, e.Unnamed = 0, most, most, most
		if listing {
			e.Attributed = most
		}
	}
	rd := r.GetRead()
	rd.EventsTaken, rd.ObservationsTaken, rd.ExportsWhole, rd.ExportsNotWhole, r.FindingsWritten = most, most, most, most, most
	for _, why := range []string{"not a record", "another run", "another tenant", "duplicate", "conflicting id"} {
		rd.EventsLeftOut[why] = most
	}
	for _, why := range []string{"not a record", "another source", "basis not claimed", "another run", "another tenant",
		"another project", "not a tool call", "duplicate", "conflicting id"} {
		rd.ObservationsLeftOut[why] = most
	}
	for code := range rd.GetPlaneBlocks() {
		rd.PlaneBlocks[code] = most
	}
}
