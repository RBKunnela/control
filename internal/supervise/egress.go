package supervise

import (
	"cmp"
	"slices"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// reportSchema03 is the version of a report that names what an egress
// source saw of its run.
const reportSchema03 = "0.3"

// joinEgress joins each egress source's connections to the supervised run
// alone, in the order the sources were given, one entry per source even when
// it saw nothing of the run. A source with a connection of the run that
// could not be placed, or one it let through that may be the run's, is in
// doubt, and every one is when the run's window is unknown.
func (e *evaluation) joinEgress() {
	w := e.window()
	_, _, whole := w.Bounds()
	for _, s := range e.in.Sources {
		if !isEgress(s) {
			continue
		}
		if !whole || !w.Readable {
			e.unwindowed = append(e.unwindowed, s.SourceID)
		}
		out := joinSource(s, w)
		if out.GetUnknownRun() > 0 {
			e.unplaced = append(e.unplaced, s.SourceID)
		}
		if out.GetUnnamed() > 0 {
			e.unnamed = append(e.unnamed, s.SourceID)
		}
		e.egress = append(e.egress, out)
	}
}

// window is the supervised run's window as its record gives it, which
// observe judges whole or not. Its record is read only when the run's project
// is known. The runs on record are those the caller looked up and the tree's.
func (e *evaluation) window() observe.RunWindow {
	run, project := e.in.Run, e.rd.projectOf()
	recorded := map[string]bool{}
	for _, id := range e.in.Recorded {
		recorded[id] = true
	}
	for _, r := range e.in.Tree {
		recorded[r.ID] = true
	}
	return observe.RunWindow{
		ID: run.ID, Tenant: run.Tenant, Project: project,
		OpenedAt: run.OpenedAt, ExpiresAt: run.ExpiresAt, ClosedAt: run.ClosedAt, Closed: run.Closed,
		Readable: project != "", Recorded: recorded,
	}
}

// joinSource counts each of s's connections, each observation id once, by
// what JoinCaller makes of it against w, and lists the first
// MaxListedConnections attributed by event time, then observation id.
func joinSource(s Source, w observe.RunWindow) *findingv1alpha1.EgressOfRun {
	desc := &observev1.SourceDescriptor{
		SourceId: s.SourceID, Kind: s.Kind, Trust: s.Trust, TenantId: s.Tenant, ProjectId: s.Project,
		EgressAccessLog: &observev1.EgressAccessLog{CallerBasis: s.CallerBasis},
	}
	out := &findingv1alpha1.EgressOfRun{SourceId: s.SourceID}
	var attributed []*observev1.Observation
	seen := map[string]bool{}
	for _, o := range s.Observations {
		if seen[o.GetObservationId()] {
			continue
		}
		seen[o.GetObservationId()] = true
		switch observe.JoinCaller(desc, o, w) {
		case observe.Attributed:
			attributed = append(attributed, o)
		case observe.OutsideWindow:
			out.OutsideWindow++
		case observe.UnknownRun:
			out.UnknownRun++
		case observe.Unnamed:
			out.Unnamed++
		}
	}
	out.Attributed = uint64(len(attributed))
	slices.SortFunc(attributed, func(a, b *observev1.Observation) int {
		return cmp.Or(a.GetEventTime().AsTime().Compare(b.GetEventTime().AsTime()), cmp.Compare(a.GetObservationId(), b.GetObservationId()))
	})
	for _, o := range attributed[:min(len(attributed), MaxListedConnections)] {
		out.Connections = append(out.Connections, &findingv1alpha1.AttributedConnection{
			ObservationId: o.GetObservationId(), Host: o.GetSubject().GetName(),
			Port:      o.GetConnection().GetPort(),
			EventTime: &timestamppb.Timestamp{Seconds: o.GetEventTime().GetSeconds(), Nanos: o.GetEventTime().GetNanos()},
		})
	}
	return out
}

// reportEgress names in the report what each egress source saw of the run.
// A report that names one carries a member "0.2" does not have, so it is
// "0.3".
func (e *evaluation) reportEgress(r *findingv1alpha1.SuperviseReport) {
	if len(e.egress) != 0 {
		r.Egress, r.SchemaVersion = e.egress, reportSchema03
	}
}
