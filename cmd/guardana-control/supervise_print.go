package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	findingv1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/supervise"
)

// superviseLines is what the command prints: the run, under a 0.2 procedure
// its children mode and tree, what was read and left out, each source, what
// each egress source saw of the run, each step's instances, each finding with what it rests on, each rule's state,
// each source the run was not checked against, and what the log took. Every
// value an input chose goes through oneLine.
func superviseLines(in supervise.Input, res *supervise.Result, unread []string, logged *findinglog.Result) []string {
	r := res.Report
	out := append([]string{
		"run " + oneLine(r.GetRunId()) + " tenant " + oneLine(r.GetTenantId()) + " project " + oneLine(r.GetProjectId()) +
			" procedure " + oneLine(r.GetProcedure().GetProcedureId()) + " version " + oneLine(r.GetProcedure().GetVersion()),
	}, treeLines(r)...)
	out = append(out,
		"events: "+countedOut(r.GetRead().GetEventsTaken(), r.GetRead().GetEventsLeftOut()),
		"observations: "+countedOut(r.GetRead().GetObservationsTaken(), r.GetRead().GetObservationsLeftOut()),
		fmt.Sprintf("exports: %d whole, %d not whole", r.GetRead().GetExportsWhole(), r.GetRead().GetExportsNotWhole()),
	)
	if blocks := r.GetRead().GetPlaneBlocks(); len(blocks) > 0 {
		var parts []string
		for _, code := range slices.Sorted(maps.Keys(blocks)) {
			parts = append(parts, fmt.Sprintf("%s %d", oneLine(code), blocks[code]))
		}
		out = append(out, "plane blocks, no denial: "+strings.Join(parts, ", "))
	}
	for _, s := range in.Sources {
		out = append(out, sourceSummary(s))
	}
	for _, path := range in.SourcesNotRead {
		out = append(out, "source "+oneLine(path)+": left out, no descriptor at that path")
	}
	out = append(out, prunedLines(in.Sources)...)
	out = append(out, egressLines(r)...)
	for _, s := range res.Steps {
		out = append(out, stepLine(s))
	}
	for _, f := range res.Findings {
		out = append(out, findingLine(f, len(r.GetRunTree()) > 0))
	}
	for _, rule := range r.GetRules() {
		out = append(out, supervisedRuleLine(rule))
	}
	for _, line := range unread {
		out = append(out, "not checked: "+line)
	}
	return append(out, loggedLines(logged)...)
}

// prunedLines name, in order of id, each source whose log is not read whole,
// by segments pruned or lines of a version this build does not read, and how
// many: the report folds them into one line.
func prunedLines(sources []supervise.Source) []string {
	var out []string
	for _, s := range slices.SortedFunc(slices.Values(sources), func(a, b supervise.Source) int { return strings.Compare(a.SourceID, b.SourceID) }) {
		if s.Pruned > 0 {
			out = append(out, fmt.Sprintf("source %s: %d segment(s) of its log were pruned", oneLine(s.SourceID), s.Pruned))
		}
		if s.Newer > 0 {
			out = append(out, fmt.Sprintf("source %s: %d line(s) of its log are of a version this build does not read; every run is in doubt", oneLine(s.SourceID), s.Newer))
		}
	}
	return out
}

// egressLines are each egress source's counts of the run's connections, then
// each connection it lists.
func egressLines(r *findingv1.SuperviseReport) []string {
	var out []string
	for _, e := range r.GetEgress() {
		id := "egress " + oneLine(e.GetSourceId()) + ": "
		out = append(out, id+fmt.Sprintf("%d attributed, %d outside the window, %d of unknown run, %d naming no run",
			e.GetAttributed(), e.GetOutsideWindow(), e.GetUnknownRun(), e.GetUnnamed()))
		for _, c := range e.GetConnections() {
			out = append(out, id+oneLine(c.GetHost())+":"+strconv.FormatUint(uint64(c.GetPort()), 10)+" at "+
				c.GetEventTime().AsTime().UTC().Format(time.RFC3339Nano)+" "+oneLine(c.GetObservationId()))
		}
	}
	return out
}

func loggedLines(logged *findinglog.Result) []string {
	if logged == nil {
		return []string{"findings log: nothing written, no event of the run was read"}
	}
	out := []string{fmt.Sprintf("findings log: %d written, %d already held", logged.Written, logged.Duplicates)}
	for _, id := range logged.Conflicts {
		out = append(out, "findings log: "+oneLine(id)+" held with other content under its verdict, not written")
	}
	return out
}

// countedOut is a count taken, then each reason something was left out with
// its count, in the reasons' order.
func countedOut(taken uint64, leftOut map[string]uint64) string {
	s := strconv.FormatUint(taken, 10) + " taken"
	for _, why := range slices.Sorted(maps.Keys(leftOut)) {
		s += fmt.Sprintf(", %d %s", leftOut[why], oneLine(why))
	}
	return s
}

func sourceSummary(s supervise.Source) string {
	line := "source " + oneLine(s.SourceID) + ": "
	if !s.Heard {
		return line + "never heard"
	}
	noun := "observations"
	if len(s.Observations) == 1 {
		noun = "observation"
	}
	return line + fmt.Sprintf("%d %s, last heard %s", len(s.Observations), noun, s.LastHeard.UTC().Format(time.RFC3339))
}

// stepLine names a step's plane requests, then apart what only the runtime
// reported of it: an observation no plane call joins is no instance of a step.
func stepLine(s supervise.StepMatch) string {
	line := "step " + oneLine(s.StepID) + ": no instance"
	if len(s.RequestIDs) > 0 {
		line = "step " + oneLine(s.StepID) + ": requests " + joinedIDs(s.RequestIDs)
	}
	if len(s.ObservationIDs) > 0 {
		line += "; reported by the runtime only: " + joinedIDs(s.ObservationIDs)
	}
	return line
}

func joinedIDs(ids []string) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = oneLine(id)
	}
	return strings.Join(out, ", ")
}

// treeLines names a 0.2 report's children mode and its tree, the supervised
// run first and each other run after its parent; a 0.1 report has neither.
func treeLines(r *findingv1.SuperviseReport) []string {
	members := r.GetRunTree()
	if len(members) == 0 {
		return nil
	}
	mode, notJudged := "children: inherit, every run of the tree judged", ""
	if r.GetChildren() == findingv1.ChildrenMode_CHILDREN_MODE_SEPARATE {
		mode, notJudged = "children: separate, the run's own calls judged", ", not judged"
	}
	out := []string{mode, "tree: " + oneLine(members[0].GetRunId())}
	for _, m := range members[1:] {
		out = append(out, "tree: "+oneLine(m.GetRunId())+" under "+oneLine(m.GetParentRunId())+notJudged)
	}
	return out
}

// findingLine is the rule, verdict, escalation and id of a finding, the run
// it names when runs are, then each record it rests on by its ids and how
// many more it left out.
func findingLine(f *findingv1.FindingRecord, namesRuns bool) string {
	fd := f.GetFinding()
	line := fmt.Sprintf("finding %s %s %s %s", oneLine(fd.GetRuleId()),
		enumWord(fd.GetVerdict().String(), "FINDING_VERDICT_"), enumWord(f.GetEscalation().String(), "ESCALATION_"),
		oneLine(fd.GetFindingId()))
	if namesRuns {
		line += " run " + oneLine(fd.GetRunId())
	}
	var refs []string
	for _, r := range f.GetRefs() {
		switch e := r.GetEvent(); {
		case e != nil && e.GetRunId() != "":
			refs = append(refs, "event "+oneLine(e.GetEventId())+" (request "+oneLine(e.GetRequestId())+", run "+oneLine(e.GetRunId())+")")
		case e != nil:
			refs = append(refs, "event "+oneLine(e.GetEventId())+" (request "+oneLine(e.GetRequestId())+")")
		case r.GetObservation() != nil:
			refs = append(refs, "observation "+oneLine(r.GetObservation().GetObservationId())+
				" (source "+oneLine(r.GetObservation().GetSourceId())+")")
		}
	}
	if n := f.GetRefsLeftOut(); n > 0 {
		refs = append(refs, fmt.Sprintf("%d more left out", n))
	}
	if len(refs) == 0 {
		return line
	}
	return line + " " + strings.Join(refs, ", ")
}

func supervisedRuleLine(r *findingv1.RuleResult) string {
	line := "rule " + oneLine(r.GetRuleId()) + " "
	switch r.GetState() {
	case findingv1.RuleState_RULE_STATE_CHECKED:
		return line + "checked"
	case findingv1.RuleState_RULE_STATE_OFF:
		return line + "off: " + oneLine(r.GetWhy())
	}
	return line + "not checked: " + oneLine(r.GetWhy())
}

// enumWord is an enum value's name without its prefix, in lower case.
func enumWord(name, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(name, prefix))
}
