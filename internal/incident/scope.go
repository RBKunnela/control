package incident

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/reviewlog/review"
)

// groupKeys are the keys a group id may be formed under, in the order they
// are tried.
var groupKeys = []review.By{review.ByProcedure, review.ByRule, review.ByDetector, review.ByRun, review.ByResource}

// sourced is a finding record and the input it is from.
type sourced struct {
	from string
	rec  *findingv1alpha1.FindingRecord
}

// scoped is what names the scope: the findings in it, the group a group
// scope names, and the ids the trail and the stop list are matched on.
type scoped struct {
	findings []sourced
	group    *review.Group
	ids      map[string]bool // finding ids
	requests map[string]bool
	events   map[string]bool
	run      string
	tenant   string
	project  string
}

func (s Scope) check() error {
	n := 0
	for _, v := range []string{s.FindingID, s.GroupID, s.RunID} {
		if v != "" {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("%w: name exactly one of a finding, a group and a run", ErrScope)
	}
	return nil
}

// checkProject refuses every input holding a record of another tenant or
// project than in's: a finding, report or import report of a findings log,
// a reviews log or review, a trail event naming one, a stop or covered
// line, a checkpoint.
func (in *Input) checkProject() error {
	other := func(t, p string) bool { return t != in.Tenant || p != in.Project }
	for i := range in.Findings {
		if err := in.Findings[i].foreign(other); err != nil {
			return err
		}
	}
	for _, foreign := range []func(func(t, p string) bool) error{in.Reviews.foreign, in.Trail.foreign, in.Stops.foreign,
		in.Checkpoints.foreign} {
		if err := foreign(other); err != nil {
			return err
		}
	}
	return nil
}

func (l *FindingsLog) foreign(other func(t, p string) bool) error {
	for _, r := range l.Records {
		t, p := recordProject(r)
		if r.GetLogHeader() == nil && other(t, p) {
			return fmt.Errorf("%w: findings log %s", ErrCrossProject, strconv.Quote(l.File))
		}
	}
	return nil
}

func (l *ReviewsLog) foreign(other func(t, p string) bool) error {
	if l == nil {
		return nil
	}
	if !l.Absent && other(l.Tenant, l.Project) {
		return fmt.Errorf("%w: reviews log %s", ErrCrossProject, strconv.Quote(l.File))
	}
	for _, line := range l.Lines {
		if other(line.Review.Tenant, line.Review.Project) {
			return fmt.Errorf("%w: reviews log %s", ErrCrossProject, strconv.Quote(l.File))
		}
	}
	return nil
}

// foreign refuses an event naming another tenant or project; an event that
// names neither is no one's and is never in a scope.
func (x *Trail) foreign(other func(t, p string) bool) error {
	if x == nil {
		return nil
	}
	for _, ev := range x.Events {
		if (ev.GetTenantId() != "" || ev.GetProjectId() != "") && other(ev.GetTenantId(), ev.GetProjectId()) {
			return fmt.Errorf("%w: trail export %s", ErrCrossProject, strconv.Quote(x.File))
		}
	}
	return nil
}

func (s *StopList) foreign(other func(t, p string) bool) error {
	if s == nil {
		return nil
	}
	for _, l := range s.Lines {
		if l.Kind != StopKindLift && other(l.TenantID, l.ProjectID) {
			return fmt.Errorf("%w: stop list %s, line %d", ErrCrossProject, strconv.Quote(s.File), l.Line)
		}
	}
	return nil
}

func (c *Checkpoints) foreign(other func(t, p string) bool) error {
	if c == nil {
		return nil
	}
	for _, e := range c.Entries {
		if other(e.Tenant, e.Project) {
			return fmt.Errorf("%w: checkpoint log %s", ErrCrossProject, strconv.Quote(c.File))
		}
	}
	return nil
}

func recordProject(r *findingv1alpha1.Record) (string, string) {
	switch {
	case r.GetFindingRecord() != nil:
		return r.GetFindingRecord().GetTenantId(), r.GetFindingRecord().GetProjectId()
	case r.GetSuperviseReport() != nil:
		return r.GetSuperviseReport().GetTenantId(), r.GetSuperviseReport().GetProjectId()
	case r.GetImportReport() != nil:
		return r.GetImportReport().GetTenantId(), r.GetImportReport().GetProjectId()
	}
	return "", ""
}

// scope finds what names in's scope. A finding or group the findings do not
// hold is refused: a package about it would hold nothing found.
func (in *Input) scope() (*scoped, error) {
	s := &scoped{ids: map[string]bool{}, requests: map[string]bool{}, events: map[string]bool{}, run: in.Scope.RunID,
		tenant: in.Tenant, project: in.Project}
	all, records := in.findingRecords()
	if in.Scope.FindingID != "" {
		s.ids[in.Scope.FindingID] = true
	}
	if in.Scope.GroupID != "" {
		g, err := findGroup(in.Scope.GroupID, in.Tenant, in.Project, records)
		if err != nil {
			return nil, err
		}
		s.group = g
		for _, m := range g.Members {
			s.ids[m.FindingID] = true
		}
	}
	for _, f := range all {
		if s.ids[f.rec.GetFinding().GetFindingId()] || s.run != "" && namesRun(f.rec, s.run) {
			s.findings = append(s.findings, f)
		}
	}
	if in.Scope.FindingID != "" && len(s.findings) == 0 {
		return nil, fmt.Errorf("%w: the findings logs given hold no finding %s", ErrScope, strconv.Quote(in.Scope.FindingID))
	}
	s.cite()
	return s, nil
}

// findingRecords are the finding records of every findings log, each with
// the id of its log.
func (in *Input) findingRecords() ([]sourced, []*findingv1alpha1.FindingRecord) {
	var all []sourced
	var records []*findingv1alpha1.FindingRecord
	for i := range in.Findings {
		for _, r := range in.Findings[i].Records {
			if f := r.GetFindingRecord(); f != nil {
				all = append(all, sourced{findingsID(i), f})
				records = append(records, f)
			}
		}
	}
	return all, records
}

// cite adds the findings in the scope, the requests they name and the
// events they cite to it.
func (s *scoped) cite() {
	for _, f := range s.findings {
		s.ids[f.rec.GetFinding().GetFindingId()] = true
		if r := f.rec.GetFinding().GetRequestId(); r != "" {
			s.requests[r] = true
		}
		for _, ref := range f.rec.GetRefs() {
			if e := ref.GetEvent(); e != nil {
				if e.GetEventId() != "" {
					s.events[e.GetEventId()] = true
				}
				if e.GetRequestId() != "" {
					s.requests[e.GetRequestId()] = true
				}
			}
		}
	}
}

// findGroup is the group id names among the findings, under whichever key
// forms it.
func findGroup(id, tenant, project string, records []*findingv1alpha1.FindingRecord) (*review.Group, error) {
	for _, by := range groupKeys {
		g, err := review.GroupFindings(by, tenant, project, records)
		if err != nil {
			return nil, fmt.Errorf("%w: grouping the findings: %w", ErrScope, err)
		}
		for i := range g.Groups {
			if g.Groups[i].ID == id {
				return &g.Groups[i], nil
			}
		}
	}
	return nil, fmt.Errorf("%w: the findings logs given form no group %s", ErrScope, strconv.Quote(id))
}

// namesRun reports whether f is about run: the run its finding, its
// supervision or a reference it cites names.
func namesRun(f *findingv1alpha1.FindingRecord, run string) bool {
	if f.GetFinding().GetRunId() == run || f.GetSupervisedRunId() == run {
		return true
	}
	return slices.ContainsFunc(f.GetRefs(), func(r *findingv1alpha1.Reference) bool { return r.GetEvent().GetRunId() == run })
}

// namesEvent reports whether ev names the scope: an event a finding in it
// cites, an event of a request one cites, the raising of a finding in it,
// an event of the scope's run, or the reloading of the project's policy.
func (s *scoped) namesEvent(ev *controlv1.Event) bool {
	if ev.GetTenantId() != s.tenant || ev.GetProjectId() != s.project {
		return false
	}
	switch {
	case s.events[ev.GetEventId()], s.requests[ev.GetRequestId()]:
		return true
	case s.ids[ev.GetFinding().GetFindingId()] && ev.GetFinding() != nil:
		return true
	case s.run != "" && ev.GetRunId() == s.run:
		return true
	}
	return ev.GetKind() == controlv1.EventKind_EVENT_KIND_POLICY_RELOADED
}

// namesReview reports whether r is of a finding in the scope, of a group
// holding one, or of the scope's group.
func (s *scoped) namesReview(r review.Review) bool {
	if r.Target.Group.ID == "" {
		return s.ids[r.Target.FindingID]
	}
	if s.group != nil && r.Target.Group.ID == s.group.ID {
		return true
	}
	return slices.ContainsFunc(r.Target.Group.Members, func(m review.Member) bool { return s.ids[m.FindingID] })
}

// stopTarget is the scope and subject a stop or lift line names: its run
// when it names no subject.
func stopTarget(l StopLine) [2]string {
	if l.Subject == "" {
		return [2]string{"run", l.RunID}
	}
	return [2]string{l.Scope, l.Subject}
}

// stopLines are the stop and covered lines naming a finding in the scope or
// the scope's run, and the lifts that end one of those stops or name the
// scope's run. A covered line stays a covered line: it is no stop.
func (s *scoped) stopLines(lines []StopLine) []StopLine {
	out, stops := s.stopsAndCovered(lines)
	for _, l := range lines {
		if l.Kind != StopKindLift {
			continue
		}
		first, ends := stops[stopTarget(l)]
		if ends && first <= l.ThroughLine || s.run != "" && stopTarget(l) == [2]string{"run", s.run} {
			out = append(out, l)
		}
	}
	slices.SortStableFunc(out, func(a, b StopLine) int { return cmp.Compare(a.Line, b.Line) })
	return out
}

// stopsAndCovered are the stop and covered lines of the scope, and the
// first line of a stop of each target among them.
func (s *scoped) stopsAndCovered(lines []StopLine) ([]StopLine, map[[2]string]int64) {
	var out []StopLine
	stops := map[[2]string]int64{}
	for _, l := range lines {
		if l.Kind == StopKindLift {
			continue
		}
		if s.ids[l.FindingID] || s.run != "" && (l.RunID == s.run || stopTarget(l) == [2]string{"run", s.run}) {
			out = append(out, l)
			if t := stopTarget(l); l.Kind == StopKindStop {
				if first, seen := stops[t]; !seen || l.Line < first {
					stops[t] = l.Line
				}
			}
		}
	}
	return out, stops
}
