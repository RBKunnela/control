package supervise_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/supervise"
)

// TestTheFindingsLogBoundsEgressAsSuperviseDoes: were the bounds to
// disagree, the log would refuse a report supervise writes.
func TestTheFindingsLogBoundsEgressAsSuperviseDoes(t *testing.T) {
	if supervise.MaxEgressSources != findinglog.MaxEgressSources || supervise.MaxListedConnections != findinglog.MaxListedConnections {
		t.Errorf("supervise bounds egress at %d sources of %d connections, the findings log at %d of %d",
			supervise.MaxEgressSources, supervise.MaxListedConnections, findinglog.MaxEgressSources, findinglog.MaxListedConnections)
	}
}

// TestAnEgressSourceThatMapsNoStatusIsRefused: without the proxy's status a
// connection it refused to authenticate reads as one it let through, so an
// authenticating, independent egress source that maps none is not read.
func TestAnEgressSourceThatMapsNoStatusIsRefused(t *testing.T) {
	s := egressSource("egress-a", conn{id: "obs-c1", at: time.Minute})
	s.MapsStatus = false
	_, err := supervise.Evaluate(supervise.Input{Procedure: procWith(t), Run: opened(), Exports: []supervise.Export{export(conforming()...)},
		Sources: []supervise.Source{source(), s}})
	const want = `supervise: input refused: source "egress-a" is of kind "egress-access-log" and maps no status, ` +
		`so a refused authentication cannot be told from an admitted one; supervise reads none`
	if !errors.Is(err, supervise.ErrInput) || err.Error() != want {
		t.Errorf("Evaluate = %v, want %q", err, want)
	}
}

const (
	unplacedWhy = `: a connection whose caller is the run could not be placed in the run's window`
	unnamedWhy  = `: a connection it let through names no run on record and is not placed outside the run's window`
	windowWhy   = `: the run's window is unknown, so what it saw cannot be placed`
)

// doubted reports whether STEP_OUTSIDE_PROCEDURE is not checked for why.
func doubted(res *supervise.Result, why string) bool {
	got := rules(res)["STEP_OUTSIDE_PROCEDURE"]
	return strings.HasPrefix(got, "RULE_STATE_NOT_CHECKED:") && strings.Contains(got, why)
}

// TestTheRunsConnectionOfNoStatusIsUnknown: a line the run's caller made
// whose status the proxy did not log may be one it refused; inside or outside
// the window it is unknown, and the run is in doubt.
func TestTheRunsConnectionOfNoStatusIsUnknown(t *testing.T) {
	res := egressEvaluate(t, opened(), egressSource("egress-a",
		conn{id: "obs-in", at: time.Minute, statusless: true},
		conn{id: "obs-out", at: 2 * time.Hour, statusless: true},
		conn{id: "obs-ok", at: 2 * time.Minute}))
	if got := listed(res); fmt.Sprint(got) != "[egress-a attributed 1 outside 0 unknown 2 [obs-ok api.example.com:443 2m0s]]" {
		t.Errorf("egress %q", got)
	}
	if !doubted(res, `source "egress-a" is in doubt`+unplacedWhy) {
		t.Errorf("a connection of no status leaves the run %s", rules(res)["STEP_OUTSIDE_PROCEDURE"])
	}
}

// TestAConnectionNamingNoRunPutsTheRunInDoubt: within the window a
// connection with no caller, one that is not a run id, or the id of a run no
// record holds, is counted unnamed and puts the run in doubt, the sources
// folded into one line; the id of a run on record, or a connection outside
// the window, is neither.
func TestAConnectionNamingNoRunPutsTheRunInDoubt(t *testing.T) {
	a := egressSource("egress-a",
		conn{id: "obs-none", at: time.Minute, nameless: true},
		conn{id: "obs-dash", caller: "-", at: time.Minute},
		conn{id: "obs-upper", caller: strings.ToUpper(runID), at: time.Minute},
		conn{id: "obs-unrecorded", caller: outsiderRun, at: time.Minute},
		conn{id: "obs-other", caller: childRun, at: time.Minute},
		conn{id: "obs-late", at: 2 * time.Hour, nameless: true})
	res := egressEvaluate(t, opened(), a)
	if got := listed(res); fmt.Sprint(got) != "[egress-a attributed 0 outside 0 unknown 0 unnamed 4 []]" {
		t.Errorf("egress %q", got)
	}
	if !doubted(res, `source "egress-a" is in doubt`+unnamedWhy) {
		t.Errorf("unnamed connections leave the run %s", rules(res)["STEP_OUTSIDE_PROCEDURE"])
	}
	res = egressEvaluate(t, opened(), a, egressSource("egress-b", conn{id: "obs-b", caller: "-", at: time.Minute}))
	if !doubted(res, `source "egress-a" and 1 more are in doubt`+unnamedWhy) {
		t.Errorf("two sources of unnamed connections leave the run %s", rules(res)["STEP_OUTSIDE_PROCEDURE"])
	}
	res = egressEvaluate(t, opened(), egressSource("egress-a",
		conn{id: "obs-other", caller: childRun, at: time.Minute},
		conn{id: "obs-late", at: 2 * time.Hour, nameless: true},
		conn{id: "obs-refused", status: 407, at: time.Minute, nameless: true}))
	if got := listed(res); fmt.Sprint(got) != "[egress-a attributed 0 outside 0 unknown 0 []]" {
		t.Errorf("egress %q", got)
	}
	if got := rules(res)["STEP_OUTSIDE_PROCEDURE"]; got != checked {
		t.Errorf("another run's, a late and a refused connection leave the run %s", got)
	}
}

// TestAnEgressSourceIsJudgedLiveAtTheRunsLatestTime: an egress source
// watches the run's window, so it is judged live at the latest of the run's
// last plane event, its opening and, once closed, its close, each read from a
// window its record gives whole; a source of spans at the last plane event.
func TestAnEgressSourceIsJudgedLiveAtTheRunsLatestTime(t *testing.T) {
	heardAt := func(s supervise.Source, at time.Duration) supervise.Source {
		s.LastHeard, s.Heard, s.HeartbeatSeconds = t0.Add(at), true, 60
		return s
	}
	late := supervise.Run{ID: runID, Tenant: tenant, Project: proj, OpenedAt: t0.Add(10 * time.Minute), ExpiresAt: t0.Add(time.Hour)}
	closed := opened()
	closed.Closed, closed.ClosedAt = true, t0.Add(30*time.Minute)
	brokenLate := late
	brokenLate.Closed = true
	before := late
	before.Closed, before.ClosedAt = true, late.OpenedAt.Add(-time.Nanosecond)
	for name, c := range map[string]struct {
		run      supervise.Run
		source   supervise.Source
		noEvents bool
		silent   []string
	}{
		"the last plane event latest":         {opened(), heardAt(egressSource("egress-a"), -30*time.Second), false, []string{"egress-a"}},
		"heard after the last plane event":    {opened(), heardAt(egressSource("egress-a"), 0), false, nil},
		"the opening latest":                  {late, heardAt(egressSource("egress-a"), 8*time.Minute), true, []string{"egress-a"}},
		"heard after the opening":             {late, heardAt(egressSource("egress-a"), 9*time.Minute+30*time.Second), true, nil},
		"the close latest":                    {closed, heardAt(egressSource("egress-a"), 28*time.Minute), false, []string{"egress-a"}},
		"heard after the close":               {closed, heardAt(egressSource("egress-a"), 29*time.Minute+30*time.Second), false, nil},
		"an opening of a window not whole":    {brokenLate, heardAt(egressSource("egress-a"), 8*time.Minute), true, nil},
		"a close before the opening":          {before, heardAt(egressSource("egress-a"), 8*time.Minute), true, nil},
		"a source of spans of a closed run":   {closed, heardAt(source(), 28*time.Minute), false, nil},
		"a source of spans of a run not seen": {late, heardAt(source(), 8*time.Minute), true, nil},
	} {
		in := supervise.Input{Procedure: procWith(t), Run: c.run, Exports: []supervise.Export{export(conforming()...)},
			Sources: []supervise.Source{c.source}}
		if c.noEvents {
			other := conforming()
			for i := range other {
				other[i].run = outsiderRun
			}
			in.Exports = []supervise.Export{export(other...)}
		}
		res := evaluate(t, in)
		if !slices.Equal(res.Silent, c.silent) {
			t.Errorf("%s: silent %v, want %v", name, res.Silent, c.silent)
		}
	}
}

// TestAWindowSuperviseCannotPlacePutsEveryEgressSourceInDoubt: with no
// opening, a close before the opening, a closed state with no close time, or
// no project to read the record by, every egress source is in doubt, one
// that saw nothing included, in one line; a whole window puts none in doubt.
func TestAWindowSuperviseCannotPlacePutsEveryEgressSourceInDoubt(t *testing.T) {
	noOpening, closedBefore, closedUntimed, noProject := opened(), opened(), opened(), opened()
	noOpening.OpenedAt = time.Time{}
	closedBefore.Closed, closedBefore.ClosedAt = true, closedBefore.OpenedAt.Add(-time.Nanosecond)
	closedUntimed.Closed = true
	for name, c := range map[string]struct {
		run       supervise.Run
		ownEvents bool
		want      string
	}{
		"no opening":                 {noOpening, true, `source "egress-a" and 1 more are in doubt` + windowWhy},
		"a close before the opening": {closedBefore, true, `source "egress-a" and 1 more are in doubt` + windowWhy},
		"closed with no close time":  {closedUntimed, true, `source "egress-a" and 1 more are in doubt` + windowWhy},
		"no project":                 {noProject, false, `source "egress-a" and 1 more are in doubt` + windowWhy},
		"a whole window":             {opened(), true, ""},
	} {
		x := conforming()
		if !c.ownEvents {
			for i := range x {
				x[i].run = outsiderRun
			}
		}
		res := evaluate(t, supervise.Input{Procedure: inheritProc(t), Run: c.run, Tree: []supervise.Run{c.run}, Exports: []supervise.Export{export(x...)},
			Sources: []supervise.Source{source(), egressSource("egress-b"), egressSource("egress-a")}})
		for _, rule := range []string{"STEP_OUTSIDE_PROCEDURE", "DENIED_ACTION_RETRIED_AROUND"} {
			got := rules(res)[rule]
			if c.want == "" && strings.Contains(got, windowWhy) || c.want != "" && !strings.Contains(got, c.want) {
				t.Errorf("%s: %s is %q, want %q", name, rule, got, c.want)
			}
		}
	}
}

// TestTheSourcesOfPrunedLogsAreOneLine: however many sources had segments
// pruned, the report names the least and counts the others.
func TestTheSourcesOfPrunedLogsAreOneLine(t *testing.T) {
	var sources []supervise.Source
	for i := range 3 {
		s := source()
		s.SourceID, s.Pruned = fmt.Sprintf("s%d", 3-i), i+1
		sources = append(sources, s)
	}
	res := egressEvaluate(t, opened(), sources...)
	const want = `source "s1" and 2 more are in doubt: segments of their logs were pruned, so what they hold is not their whole logs`
	got := rules(res)["STEP_OUTSIDE_PROCEDURE"]
	if !doubted(res, want) || strings.Count(got, "pruned") != 1 {
		t.Errorf("STEP_OUTSIDE_PROCEDURE is %q, want one line: %s", got, want)
	}
}

// TestConnectionsInOneSecondAreListedByTheirNanoseconds: two connections in
// the same second are ordered by time first, so the earlier is listed first
// whatever its id, and each keeps its nanoseconds.
func TestConnectionsInOneSecondAreListedByTheirNanoseconds(t *testing.T) {
	res := egressEvaluate(t, opened(), egressSource("egress-a",
		conn{id: "obs-a", at: time.Minute + 900*time.Millisecond},
		conn{id: "obs-b", at: time.Minute + 100*time.Millisecond}))
	if got := listed(res); fmt.Sprint(got) != "[egress-a attributed 2 outside 0 unknown 0 [obs-b api.example.com:443 1m0.1s, obs-a api.example.com:443 1m0.9s]]" {
		t.Errorf("egress %q", got)
	}
}
