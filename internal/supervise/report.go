package supervise

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/trailchain"
)

// ruleState is what became of one rule, and why when it was not checked.
type ruleState struct {
	state findingv1alpha1.RuleState
	why   string
}

var checked = ruleState{state: findingv1alpha1.RuleState_RULE_STATE_CHECKED}

func notChecked(why string) ruleState {
	return ruleState{state: findingv1alpha1.RuleState_RULE_STATE_NOT_CHECKED, why: why}
}

func off(member string) ruleState {
	return ruleState{state: findingv1alpha1.RuleState_RULE_STATE_OFF, why: "the procedure leaves " + member + " out"}
}

// notApplied is a rule the procedure's schema knows that this build does
// not apply.
var notApplied = notChecked("this build does not apply the rule")

// states says which rules apply. With no event of the run none does. A rule
// that rests on something not seen applies only once nothing more can arrive
// and nothing was left out of what did: on a closed run, from exports that
// are all whole.
func (e *evaluation) states() map[string]ruleState {
	out := make(map[string]ruleState, len(ruleTable))
	for _, id := range RuleIDsOf(e.p.schema) {
		out[id] = notApplied
	}
	base := checked
	if len(e.rd.events) == 0 {
		base = notChecked("no plane event of the run")
	}
	absence := base
	if absence.state == checked.state {
		absence = e.absenceState()
	}
	for _, id := range ruleIDs {
		out[id] = base
	}
	out[RuleRequiredStepSkipped], out[RuleStepOutOfOrder], out[RuleContinuedAfterFailure] = absence, absence, absence
	if base.state == checked.state {
		e.untimedStates(out)
	}
	if e.p.maxDenials == 0 {
		out[RuleRepeatedDenial] = off("max_denials")
	}
	if e.p.deadlineSeconds == 0 {
		out[RuleDeadlineExceeded] = off("deadline_seconds")
	}
	e.states02(out, base)
	return out
}

// untimedStates leaves unchecked what events without a time cannot tell.
// With no event that has a time, no time and no order can be told; with one
// event that has none, the run may have lasted longer than its timed events
// span, so only a breach on that span is told.
func (e *evaluation) untimedStates(out map[string]ruleState) {
	switch {
	case e.first == nil:
		untimed := notChecked("no event of the run has a time")
		out[RuleDeadlineExceeded] = untimed
		for _, id := range []string{RuleStepOutOfOrder, RuleContinuedAfterFailure} {
			if out[id].state == checked.state {
				out[id] = untimed
			}
		}
	case e.untimed && !e.pastDeadline():
		out[RuleDeadlineExceeded] = notChecked("an event of the run has no time")
	}
}

func (e *evaluation) absenceState() ruleState {
	if !e.in.Run.Closed {
		return notChecked("the run is open")
	}
	if e.p.children == ChildrenInherit {
		for _, r := range treeOf(e.in) {
			if !r.Closed {
				return notChecked("run " + r.ID + " of the tree is open")
			}
		}
	}
	for _, x := range e.in.Exports {
		if !x.Whole {
			return notChecked("an export is not whole: " + x.NotWhole)
		}
	}
	return checked
}

func (e *evaluation) result(drafts []draft, states map[string]ruleState) *Result {
	e.doubtCut(states)
	if s, on := states[RuleExceptionTaken]; on && s.state == checked.state {
		states[RuleExceptionTaken] = e.takenState(states, checked)
	}
	s := scope{tenant: e.in.Run.Tenant, project: e.rd.projectOf(), run: e.in.Run.ID, proc: e.p}
	res := &Result{PlaneBlocks: map[string]uint64{}, SourcesNotRead: e.in.SourcesNotRead,
		NeverHeard: e.neverHeard, Silent: e.lapsed}
	for _, d := range drafts {
		res.Findings = append(res.Findings, s.record(d))
	}
	res.Report = &findingv1alpha1.SuperviseReport{
		SchemaVersion: RecordSchemaVersion, TenantId: s.tenant, ProjectId: s.project, RunId: s.run,
		Procedure: s.procedureRef(), Read: e.rd.counts, FindingsWritten: uint64(len(res.Findings)),
	}
	for _, r := range ruleTable {
		if slices.Contains(r.schemas, e.p.schema) {
			res.Report.Rules = append(res.Report.Rules, &findingv1alpha1.RuleResult{
				RuleId: r.id, RuleVersion: r.version, State: states[r.id].state, Why: states[r.id].why})
		}
	}
	e.reportTree(res.Report)
	e.reportSources(res.Report)
	e.reportEgress(res.Report)
	for _, rq := range e.reqs {
		if rq.terminal.GetKind() == blocked && !rq.denied() {
			res.PlaneBlocks[rq.blockCode()]++
		}
	}
	res.Report.Read.PlaneBlocks = maps.Clone(res.PlaneBlocks)
	for i, step := range e.p.steps {
		m := StepMatch{StepID: step.ID, ObservationIDs: e.reported[i]}
		for _, in := range e.ofStep[i] {
			m.RequestIDs = append(m.RequestIDs, in.request)
		}
		res.Steps = append(res.Steps, m)
	}
	res.Instances, res.Rests = e.instancesOf(res.Findings)
	return res
}

// doubtCut leaves not checked every rule that would read as checked while
// a record of the run is in doubt: the left-out copy, the missing link or the
// order its links do not give may hold the failure, denial, tool or time a
// rule looks for. A request in doubt touches every rule; a request whose end
// was not read, waiting on no approval or of a closed run, those that read
// how a call ended; an observation, a source
// whose imports refused a copy that may be a call of a run judged, a source
// that may have missed a call, and a span walk cut short only those that read
// a source's reports. A rule already not checked names its own reason first
// and each doubt after it. Findings stand, at the verdict the doubt allows.
func (e *evaluation) doubtCut(states map[string]ruleState) {
	every, ends, reports := e.doubts()
	for id, s := range states {
		causes := slices.Clone(every)
		if slices.Contains(endRules, id) {
			causes = append(causes, ends...)
		}
		if slices.Contains(reportRules, id) {
			causes = append(causes, reports...)
		}
		causes = slices.DeleteFunc(causes, func(c string) bool { return c == s.why })
		switch {
		case id == RuleExceptionTaken || len(causes) == 0 || s == notApplied:
		case s.state == checked.state:
			states[id] = notChecked(strings.Join(causes, "; "))
		case s.state == findingv1alpha1.RuleState_RULE_STATE_NOT_CHECKED:
			states[id] = notChecked(s.why + "; " + strings.Join(causes, "; "))
		}
	}
}

// doubts names, in a fixed order, what puts every rule in doubt, what puts
// in doubt the rules that read how a call ended, and what puts in doubt the
// rules that read a source's reports.
func (e *evaluation) doubts() (every, ends, reports []string) {
	every, ends = e.requestDoubts()
	return every, ends, e.reportDoubts()
}

// requestDoubts names the requests in doubt, and the others whose end was
// not read: such a request may yet be blocked, fail or complete. One waiting
// on an approval is left out only while its run is open; a closed run's
// request waits on nothing, so its approval, start and end are events no
// rule read.
func (e *evaluation) requestDoubts() (every, ends []string) {
	closed := map[string]bool{}
	for _, r := range treeOf(e.in) {
		closed[r.ID] = r.Closed
	}
	var requests, unended []string
	for _, rq := range e.reqs {
		if rq.doubt {
			requests = append(requests, rq.id)
		}
		if rq.terminal == nil && !rq.doubt && (!rq.waiting || closed[rq.events[0].GetRunId()]) {
			unended = append(unended, rq.id)
		}
	}
	if why := inDoubt("request", requests); why != "" {
		every = append(every, why)
	}
	if why := inDoubt("request", unended); why != "" {
		ends = append(ends, why+": its end was not read")
	}
	return every, ends
}

// reportDoubts names what may have left a call no source reported, or a
// report that is a plane call.
func (e *evaluation) reportDoubts() []string {
	var reports, sources []string
	if e.anySilent {
		// A report that did not arrive is a call no one saw.
		reports = append(reports, silentWhy)
	}
	for id, judged := range e.refusedJudged {
		if judged {
			sources = append(sources, id)
		}
	}
	if why := inDoubt("observation", slices.Collect(maps.Keys(e.rd.obsDoubt))); why != "" {
		reports = append(reports, why)
	}
	if why := inDoubt("source", sources); why != "" {
		reports = append(reports, why+": an import refused a copy that may be a call of a run judged")
	}
	if why := inDoubt("source", e.sampled); why != "" {
		reports = append(reports, why+": its descriptor does not say it reports every call")
	}
	if why := inDoubt("source", e.unclosed); why != "" {
		reports = append(reports, why+": its log holds a write no import report closes")
	}
	if why := inDoubt("source", e.unplaced); why != "" {
		reports = append(reports, why+": a connection whose caller is the run could not be placed in the run's window")
	}
	if why := inDoubt("source", e.unnamed); why != "" {
		reports = append(reports, why+": a connection it let through names no run on record and is not placed outside the run's window")
	}
	if why := inDoubt("source", e.unwindowed); why != "" {
		reports = append(reports, why+": the run's window is unknown, so what it saw cannot be placed")
	}
	reports = append(reports, e.prunedDoubts()...)
	if slices.Contains(slices.Collect(maps.Values(e.joinDoubt)), true) {
		reports = append(reports, "a span walk ran out of steps, so a source's report may be a plane call")
	}
	return reports
}

// prunedDoubts says in one line which sources' logs had segments pruned,
// and for one source how many: a call one reported in such a segment is not
// read.
func (e *evaluation) prunedDoubts() []string {
	ids := slices.Collect(maps.Keys(e.pruned))
	switch len(ids) {
	case 0:
		return nil
	case 1:
		return []string{inDoubt("source", ids) + ": " + strconv.Itoa(e.pruned[ids[0]]) +
			" segment(s) of its log were pruned, so what it holds is not its whole log"}
	}
	return []string{inDoubt("source", ids) + ": segments of their logs were pruned, so what they hold is not their whole logs"}
}

// inDoubt names the least of ids, quoted and cut as a producer's bytes are,
// and counts the others; "" when there are none.
func inDoubt(kind string, ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	least := kind + " " + trailchain.Quoted(slices.Min(ids), trailchain.MaxQuotedIDBytes)
	if len(ids) == 1 {
		return least + " is in doubt"
	}
	return least + " and " + strconv.Itoa(len(ids)-1) + " more are in doubt"
}

// reportRules are the rules that read a source's reports of calls no plane
// call joins.
var reportRules = []string{RuleStepOutsideProcedure, RuleDeniedActionRetriedAround}

// endRules are the rules that read whether a call ended blocked by a denial
// or failed.
var endRules = []string{RuleRepeatedDenial, RuleContinuedAfterFailure, RuleDeniedActionRetriedArguments,
	RuleDeniedActionRetriedResource, RuleDeniedActionRetriedAround}

// reportSchema02 is the version of a report that carries the children mode
// and the run tree, which a 0.2 procedure's report always does, or names a
// source it could not rely on.
const reportSchema02 = "0.2"

var childrenModes = map[Children]findingv1alpha1.ChildrenMode{
	ChildrenInherit:  findingv1alpha1.ChildrenMode_CHILDREN_MODE_INHERIT,
	ChildrenSeparate: findingv1alpha1.ChildrenMode_CHILDREN_MODE_SEPARATE,
}

// reportTree names the children mode and the tree in a 0.2 procedure's
// report, the supervised run first and each other run after its parent; a
// 0.1 report names neither.
func (e *evaluation) reportTree(r *findingv1alpha1.SuperviseReport) {
	if e.p.schema != ProcedureSchema02 {
		return
	}
	r.SchemaVersion, r.Children = reportSchema02, childrenModes[e.p.children]
	for _, run := range treeOf(e.in) {
		r.RunTree = append(r.RunTree, &findingv1alpha1.RunTreeMember{RunId: run.ID, ParentRunId: run.Parent})
	}
}

// reportSources names in the report each source it could not rely on: each
// not read, then each never heard, then each silent. A report that names one
// carries a member "0.1" does not have, so it is "0.2".
func (e *evaluation) reportSources(r *findingv1alpha1.SuperviseReport) {
	heartbeat := make(map[string]uint32, len(e.in.Sources))
	for _, s := range e.in.Sources {
		heartbeat[s.SourceID] = s.HeartbeatSeconds
	}
	for range e.in.SourcesNotRead {
		r.SourcesInDoubt = append(r.SourcesInDoubt, &findingv1alpha1.SourceInDoubt{State: findingv1alpha1.SourceState_SOURCE_STATE_NOT_READ})
	}
	for _, group := range []struct {
		ids   []string
		state findingv1alpha1.SourceState
	}{{e.neverHeard, findingv1alpha1.SourceState_SOURCE_STATE_NEVER_HEARD}, {e.lapsed, findingv1alpha1.SourceState_SOURCE_STATE_SILENT}} {
		for _, id := range group.ids {
			r.SourcesInDoubt = append(r.SourcesInDoubt, &findingv1alpha1.SourceInDoubt{SourceId: id, State: group.state, HeartbeatSeconds: heartbeat[id]})
		}
	}
	if len(r.SourcesInDoubt) != 0 {
		r.SchemaVersion = reportSchema02
	}
}
