package incident_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/reviewlog/review"
)

func inputOf(t *testing.T, p *incident.Package, id string) incident.InputRecord {
	t.Helper()
	for _, in := range p.Inputs {
		if in.ID == id {
			return in
		}
	}
	t.Fatalf("no input %s in %+v", id, p.Inputs)
	return incident.InputRecord{}
}

// TestEachInputIsCompleteGappedOrMissing: an input is gapped, naming its
// gap, at the first unit of each gap a reader reports, complete without
// one, and missing when not given or when the path given does not exist.
func TestEachInputIsCompleteGappedOrMissing(t *testing.T) {
	for name, c := range map[string]struct {
		edit  func(*incident.Input)
		id    string
		state string
		gap   string
	}{
		"findings whole":          {func(*incident.Input) {}, "findings-1", incident.StateComplete, ""},
		"findings, one pruned":    {func(in *incident.Input) { in.Findings[0].Pruned = 1 }, "findings-1", incident.StateGapped, "1 segment(s) pruned"},
		"findings, one tail byte": {func(in *incident.Input) { in.Findings[0].TailBytes = 1 }, "findings-1", incident.StateGapped, "a write no report closes"},
		"findings, held tail":     {func(in *incident.Input) { in.Findings[0].TailBytes, in.Findings[0].TailHeld = 1, true }, "findings-1", incident.StateGapped, "a write still open"},
		"findings absent": {func(in *incident.Input) {
			in.Findings[0].Absent, in.Findings[0].Records = true, nil
			in.Scope = incident.Scope{RunID: runA}
		}, "findings-1", incident.StateMissing, ""},
		"reviews whole":            {func(*incident.Input) {}, "reviews", incident.StateComplete, ""},
		"reviews, one tail byte":   {func(in *incident.Input) { in.Reviews.TailBytes = 1 }, "reviews", incident.StateGapped, "1 byte(s) after the last whole line"},
		"reviews not given":        {func(in *incident.Input) { in.Reviews = nil }, "reviews", incident.StateMissing, ""},
		"trail whole":              {func(*incident.Input) {}, "trail", incident.StateComplete, ""},
		"trail after a cursor":     {func(in *incident.Input) { in.Trail.Whole, in.Trail.NotWhole = false, "it starts after a cursor" }, "trail", incident.StateGapped, "it starts after a cursor"},
		"trail not whole, unnamed": {func(in *incident.Input) { in.Trail.Whole = false }, "trail", incident.StateGapped, "the export is not whole"},
		"trail absent":             {func(in *incident.Input) { in.Trail.Absent, in.Trail.Events = true, nil }, "trail", incident.StateMissing, ""},
		"stops whole":              {func(*incident.Input) {}, "stops", incident.StateComplete, ""},
		"stops, a line unread":     {func(in *incident.Input) { in.Stops.Unread = []int64{5} }, "stops", incident.StateGapped, "line 5 could not be read"},
		"stops, a tail byte":       {func(in *incident.Input) { in.Stops.TailBytes = 1 }, "stops", incident.StateGapped, "1 byte(s) after the last newline"},
		"stops, no header":         {func(in *incident.Input) { in.Stops.NoHeader = true }, "stops", incident.StateGapped, "no header line opens the list"},
		"stops not given":          {func(in *incident.Input) { in.Stops = nil }, "stops", incident.StateMissing, ""},
		"checkpoints whole":        {func(*incident.Input) {}, "checkpoints", incident.StateComplete, ""},
		"checkpoints, one pruned":  {func(in *incident.Input) { in.Checkpoints.PrunedBefore = 1 }, "checkpoints", incident.StateGapped, "1 checkpoint(s) in pruned segments"},
		"checkpoints, more":        {func(in *incident.Input) { in.Checkpoints.More = true }, "checkpoints", incident.StateGapped, "later checkpoints were not read"},
		"checkpoints, dropped":     {func(in *incident.Input) { in.Checkpoints.Dropped, in.Checkpoints.Entries = true, nil }, "checkpoints", incident.StateGapped, "tombstones"},
		"coverage given":           {func(*incident.Input) {}, "coverage", incident.StateComplete, ""},
		"coverage not given":       {func(in *incident.Input) { in.Coverage = nil }, "coverage", incident.StateMissing, ""},
	} {
		in := fullInput()
		c.edit(&in)
		got := inputOf(t, mustRead(t, mustExport(t, in)), c.id)
		switch {
		case got.State != c.state:
			t.Errorf("%s: input %s is %s, want %s: %+v", name, c.id, got.State, c.state, got)
		case c.state == incident.StateGapped && !slices.ContainsFunc(got.Gaps, func(g string) bool { return strings.Contains(g, c.gap) }):
			t.Errorf("%s: gaps %q do not name %q", name, got.Gaps, c.gap)
		case c.state == incident.StateMissing && got.Why == "":
			t.Errorf("%s: missing with no why", name)
		case c.state == incident.StateComplete && (len(got.Gaps) > 0 || got.Why != ""):
			t.Errorf("%s: complete with gaps or a why: %+v", name, got)
		}
	}
}

// TestNoFindingsLogGivenIsMissing: an export of a run with no findings log
// still names the findings input, missing.
func TestNoFindingsLogGivenIsMissing(t *testing.T) {
	in := fullInput()
	in.Findings, in.Scope = nil, incident.Scope{RunID: runA}
	p := mustRead(t, mustExport(t, in))
	if got := inputOf(t, p, "findings"); got.State != incident.StateMissing || got.Why != "not given" {
		t.Errorf("findings input %+v", got)
	}
}

// TestACheckpointLogItsCallerCannotReadIsMissingWithWhy: a caller's reason
// for reading no checkpoint log is the input's why; a log it did read wins
// over the reason, and with neither the log was not given.
func TestACheckpointLogItsCallerCannotReadIsMissingWithWhy(t *testing.T) {
	in := fullInput()
	read := in.Checkpoints
	in.Checkpoints, in.CheckpointsUnread = nil, "no reader here"
	p := mustRead(t, mustExport(t, in))
	if got := inputOf(t, p, "checkpoints"); got.State != incident.StateMissing || got.Why != "no reader here" || got.File != "" {
		t.Errorf("checkpoints input %+v", got)
	}
	in.Checkpoints = read
	p = mustRead(t, mustExport(t, in))
	if got := inputOf(t, p, "checkpoints"); got.State != incident.StateComplete || len(p.Checkpoints) == 0 {
		t.Errorf("checkpoints input %+v with %d checkpoints", got, len(p.Checkpoints))
	}
	in.Checkpoints, in.CheckpointsUnread = nil, ""
	p = mustRead(t, mustExport(t, in))
	if got := inputOf(t, p, "checkpoints"); got.State != incident.StateMissing || got.Why != "not given" {
		t.Errorf("checkpoints input %+v", got)
	}
}

// TestAFailedReactionIsNeverAStop: a finding that escalates to an alert,
// whose reaction wrote no stop, has no stop in the package; a covered line
// naming it is a covered record, never a stop; and the reaction attempts
// and the notification delivery are always missing.
func TestAFailedReactionIsNeverAStop(t *testing.T) {
	in := fullInput()
	in.Stops.Lines = []incident.StopLine{stop(2, "f-2", runB), covered(3, "f-1", runA)}
	p := mustRead(t, mustExport(t, in))
	if len(p.Stops) != 0 || len(p.Lifts) != 0 {
		t.Errorf("stops %+v, lifts %+v: f-1's reaction wrote no stop", p.Stops, p.Lifts)
	}
	if len(p.Covered) != 1 || p.Covered[0].FindingID != "f-1" {
		t.Errorf("covered %+v, want f-1's covered line", p.Covered)
	}
	for _, id := range []string{incident.InputReactionAttempts, incident.InputNotification} {
		if got := inputOf(t, p, id); got.State != incident.StateMissing || got.Why == "" {
			t.Errorf("input %s is %+v, want missing with why", id, got)
		}
	}
	in.Stops = nil
	p = mustRead(t, mustExport(t, in))
	if len(p.Stops) != 0 || inputOf(t, p, "stops").State != incident.StateMissing {
		t.Errorf("no stop list given: stops %+v, input %+v", p.Stops, inputOf(t, p, "stops"))
	}
}

// TestALiftIsTakenOnlyWhenItEndsAStopOfTheScope: a lift of the stop's run
// through its line ends it; one through an earlier line, or of another run,
// does not, and is left out.
func TestALiftIsTakenOnlyWhenItEndsAStopOfTheScope(t *testing.T) {
	for name, c := range map[string]struct {
		lift  incident.StopLine
		taken bool
	}{
		"through the stop's line": {lift(5, runA, 2), true},
		"through an earlier line": {lift(4, runA, 1), false},
		"of another run":          {lift(4, runB, 9), false},
	} {
		in := fullInput()
		in.Stops.Lines = []incident.StopLine{stop(2, "f-1", runA), c.lift}
		if p := mustRead(t, mustExport(t, in)); (len(p.Lifts) == 1) != c.taken {
			t.Errorf("%s: lifts %+v, taken %v", name, p.Lifts, c.taken)
		}
	}
}

func alien(r *findingv1alpha1.Record) *findingv1alpha1.Record {
	r.GetFindingRecord().ProjectId = "billing"
	return r
}

// TestAnInputOfAnotherProjectIsRefused: a record of another tenant or
// project in any input refuses the export; the same records of the scope's
// project are taken.
func TestAnInputOfAnotherProjectIsRefused(t *testing.T) {
	for name, edit := range map[string]func(*incident.Input){
		"a finding": func(in *incident.Input) {
			in.Findings[0].Records = append(in.Findings[0].Records, alien(confirmed("f-9", runB)))
		},
		"a report": func(in *incident.Input) {
			r := report()
			r.GetSuperviseReport().TenantId = "other"
			in.Findings[0].Records = append(in.Findings[0].Records, r)
		},
		"a reviews log": func(in *incident.Input) { in.Reviews.Project = "billing" },
		"a review": func(in *incident.Input) {
			l := reviewOf("f-1", 2)
			l.Review.Project = "billing"
			in.Reviews.Lines = append(in.Reviews.Lines, l)
		},
		"an event": func(in *incident.Input) {
			ev := events("f-1", runA)[1]
			ev.TenantId = "other"
			in.Trail.Events = append(in.Trail.Events, ev)
		},
		"a stop": func(in *incident.Input) {
			s := stop(5, "f-1", runA)
			s.ProjectID = "billing"
			in.Stops.Lines = append(in.Stops.Lines, s)
		},
		"a covered line": func(in *incident.Input) {
			c := covered(5, "f-9", runB)
			c.TenantID = "other"
			in.Stops.Lines = append(in.Stops.Lines, c)
		},
		"a checkpoint": func(in *incident.Input) {
			in.Checkpoints.Entries = append(in.Checkpoints.Entries, incident.Checkpoint{Plane: "p", Tenant: tenant, Project: "billing", Sequence: 2})
		},
	} {
		in := fullInput()
		edit(&in)
		if _, err := incident.Export(in, incident.Limits{}); !errors.Is(err, incident.ErrCrossProject) {
			t.Errorf("%s of another project: Export = %v, want ErrCrossProject", name, err)
		}
	}
	in := fullInput()
	ev := events("f-9", runB)[1]
	ev.TenantId, ev.ProjectId = "", ""
	in.Trail.Events = append(in.Trail.Events, ev)
	if _, err := incident.Export(in, incident.Limits{}); err != nil {
		t.Errorf("an event naming no tenant or project, which names no scope: %v", err)
	}
}

// TestTheScopeNamesOneTargetTheFindingsHold: none or two targets, no
// tenant, and a finding or group the findings do not hold are refused; a
// group is found by its id and holds its members' records; a run holds
// what names it.
func TestTheScopeNamesOneTargetTheFindingsHold(t *testing.T) {
	for name, scope := range map[string]incident.Scope{
		"none":             {},
		"two":              {FindingID: "f-1", RunID: runA},
		"an absent one":    {FindingID: "f-9"},
		"an absent group":  {GroupID: "grp-00000000000000000000000000000000"},
		"a finding of two": {FindingID: "f-1", GroupID: "grp-x"},
	} {
		in := fullInput()
		in.Scope = scope
		if _, err := incident.Export(in, incident.Limits{}); !errors.Is(err, incident.ErrScope) {
			t.Errorf("scope %s: Export = %v, want ErrScope", name, err)
		}
	}
	in := fullInput()
	in.Tenant = ""
	if _, err := incident.Export(in, incident.Limits{}); !errors.Is(err, incident.ErrScope) {
		t.Errorf("no tenant: Export = %v, want ErrScope", err)
	}
	in = fullInput()
	in.Findings[0].Records = append(in.Findings[0].Records, finding("f-3", runA, controlv1.FindingVerdict_FINDING_VERDICT_SUSPECTED))
	in.Scope = incident.Scope{RunID: runA}
	byRun := mustRead(t, mustExport(t, in))
	if len(byRun.Findings) != 2 || len(byRun.Stops) != 1 || byRun.Stops[0].RunID != runA {
		t.Errorf("run scope: findings %+v, stops %+v", byRun.Findings, byRun.Stops)
	}
	in.Scope = incident.Scope{GroupID: groupOfRunA(t)}
	byGroup := mustRead(t, mustExport(t, in))
	if len(byGroup.Groups) != 1 || len(byGroup.Groups[0].Members) != 2 || len(byGroup.Findings) != 2 {
		t.Errorf("group scope: groups %+v, findings %d", byGroup.Groups, len(byGroup.Findings))
	}
}

// groupOfRunA is the id of the run group of run A, as the reviews form it.
func groupOfRunA(t *testing.T) string {
	t.Helper()
	return review.GroupID(review.ByRun, tenant, project, []string{runA})
}
