package coverage

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// MaxRunRows bounds the rows of a run and a joined egress source a report
// names; the rest are counted.
const MaxRunRows = 256

// Runs is what the runs directory given gave the egress join.
type Runs struct {
	// Windows holds, by run id, the window of each run a joined source's
	// connection names as its caller and the caller looked up; one whose
	// record was absent, unreadable, refused or pruned is not Readable. An id
	// it lacks was not looked up, so a connection naming it names no run.
	Windows map[string]observe.RunWindow
}

// RunEgress is what one joined egress source saw of one run: connections
// within its window, outside it, and those its record or the proxy's status
// cannot place.
type RunEgress struct {
	RunID, SourceID                       string
	Attributed, OutsideWindow, UnknownRun int
}

// EgressJoin is one egress source given and what of its connections is of
// no run: refused by the proxy or of another tenant or project, or naming no
// run on record. Only an admitted source's connections are counted.
type EgressJoin struct {
	SourceID     string
	Admission    observe.EgressAdmission
	Unattributed int
	Unnamed      int
}

// JoinedConnections is the connections of src that the egress join counts,
// each observation id once: none unless src is an egress source whose
// descriptor ADR-0094 admits, and then its own connections.
func JoinedConnections(src Source) []*observev1.Observation {
	d := src.Descriptor
	if d.GetKind() != observe.KindEgressAccessLog || observe.AdmitEgressDescriptor(d) != observe.EgressAdmitted {
		return nil
	}
	var out []*observev1.Observation
	seen := map[string]bool{}
	for _, r := range src.Records {
		o := r.GetObservation()
		if o.GetSubject().GetKind() != observev1.SubjectKind_SUBJECT_KIND_CONNECTION || o.GetConnection() == nil ||
			o.GetSource().GetSourceId() != d.GetSourceId() || seen[o.GetObservationId()] {
			continue
		}
		seen[o.GetObservationId()] = true
		out = append(out, o)
	}
	return out
}

// check refuses a window filed under another id than its run's, or under no
// run id.
func (r *Runs) check() error {
	if r == nil {
		return nil
	}
	for id, w := range r.Windows {
		if !observe.ValidRunID(id) || w.ID != id {
			return fmt.Errorf("%w: the window of run %s is filed under %s", ErrInput, printable(w.ID), printable(id))
		}
	}
	return nil
}

// runKey names a run row: a run, and a source by its place in the input.
type runKey struct {
	run    string
	source int
}

// joinRuns joins each admitted egress source's connections to the run its
// caller names, and returns the run rows by run id then source, cut at
// MaxRunRows, how many were cut, and a join per egress source in the order
// given.
func (in Input) joinRuns() ([]RunEgress, int, []EgressJoin) {
	rows := map[runKey]*RunEgress{}
	var joins []EgressJoin
	for i := range in.Sources {
		d := in.Sources[i].Descriptor
		if d.GetKind() != observe.KindEgressAccessLog {
			continue
		}
		j := EgressJoin{SourceID: d.GetSourceId(), Admission: observe.AdmitEgressDescriptor(d)}
		for _, o := range JoinedConnections(in.Sources[i]) {
			in.Runs.count(d, o, &j, func(run string) *RunEgress {
				k := runKey{run, i}
				if rows[k] == nil {
					rows[k] = &RunEgress{RunID: run, SourceID: j.SourceID}
				}
				return rows[k]
			})
		}
		joins = append(joins, j)
	}
	keys := slices.SortedFunc(maps.Keys(rows), func(a, b runKey) int {
		return cmp.Or(cmp.Compare(a.run, b.run), cmp.Compare(a.source, b.source))
	})
	cut := max(len(keys)-MaxRunRows, 0)
	out := make([]RunEgress, 0, len(keys)-cut)
	for _, k := range keys[:len(keys)-cut] {
		out = append(out, *rows[k])
	}
	return out, cut, joins
}

// count joins o, a connection of the source d describes, to the window of
// the run its line names. A caller its line was not imported to authenticate
// picks no window, since any run could have made it. A run with no readable
// record, or one not looked up, says nothing of its tenant, so the source's
// stands for it: the source's own connection is then of unknown run or names
// no run.
func (r *Runs) count(d *observev1.SourceDescriptor, o *observev1.Observation, j *EgressJoin, row func(string) *RunEgress) {
	caller := observe.NamedRun(o)
	w := r.Windows[caller]
	if !w.Readable {
		w.Tenant = d.GetTenantId()
	}
	switch observe.JoinCaller(d, o, w) {
	case observe.Attributed:
		row(caller).Attributed++
	case observe.OutsideWindow:
		row(caller).OutsideWindow++
	case observe.UnknownRun:
		row(caller).UnknownRun++
	case observe.Unnamed:
		j.Unnamed++
	default:
		j.Unattributed++
	}
}

// runLines prints a row per run and joined source, a line counting those
// cut, then a row per egress source.
func runLines(rows []RunEgress, cut int, joins []EgressJoin) []string {
	out := make([]string, 0, len(rows)+1+len(joins))
	for _, e := range rows {
		out = append(out, fmt.Sprintf("egress of run %s by %s: %d attributed, %d outside the window, %d of unknown run; %s",
			printable(e.RunID), printable(e.SourceID), e.Attributed, e.OutsideWindow, e.UnknownRun, NoPlaneDecidesEgress))
	}
	if cut > 0 {
		out = append(out, fmt.Sprintf("egress of runs: %d more rows not printed", cut))
	}
	for _, j := range joins {
		if j.Admission != observe.EgressAdmitted {
			out = append(out, fmt.Sprintf("egress by %s: not joined: %s; %s", printable(j.SourceID), j.Admission, NoPlaneDecidesEgress))
			continue
		}
		out = append(out, fmt.Sprintf("egress by %s not of a run: %d unattributed, %d naming no run; %s",
			printable(j.SourceID), j.Unattributed, j.Unnamed, NoPlaneDecidesEgress))
	}
	return out
}

// runGaps reports a run row of unknown run, a joined source's connection
// naming no run, or a run row cut: none of them is no egress.
func (r *Report) runGaps() bool {
	if r.RunRowsCut > 0 {
		return true
	}
	for _, e := range r.RunRows {
		if e.UnknownRun > 0 {
			return true
		}
	}
	for _, j := range r.EgressJoins {
		if j.Unnamed > 0 {
			return true
		}
	}
	return false
}
