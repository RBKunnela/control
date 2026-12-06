package observe

import (
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
)

// Attribution is what JoinCaller makes of one connection against one run.
// The zero value is Unattributed, so an answer nobody gave attributes
// nothing.
type Attribution int

const (
	// Unattributed is a connection that is not the run's: refused by the
	// proxy, of a source that cannot name a run, of another tenant or project,
	// of another run on record, or placed outside the run's window.
	Unattributed Attribution = iota
	// Attributed is a connection the run made within its window.
	Attributed
	// OutsideWindow is a connection whose authenticated caller is the run, at
	// a time outside the run's window: a proxy may keep a credential cached
	// after the run closed.
	OutsideWindow
	// UnknownRun is a connection whose caller is the run, when the run's
	// record, its window, the connection's time or the proxy's status cannot
	// place it. It is never no egress.
	UnknownRun
	// Unnamed is a connection the proxy let through that nothing shows is not
	// the run's: it names no run, a run no record holds, or a caller its line
	// was not imported to authenticate, and it is not placed outside the
	// run's window.
	Unnamed
)

// RunWindow is what a run's record says of when the run could make a
// connection. Its zero value attributes nothing.
type RunWindow struct {
	ID, Tenant, Project string
	// ClosedAt is zero while the run is open, and Closed says whether the
	// record says it was closed.
	OpenedAt, ExpiresAt, ClosedAt time.Time
	Closed                        bool
	// Readable is false when the record could not be read, or is pruned.
	Readable bool
	// Recorded holds the well-formed ids of other runs whose record the
	// runs directory holds; a caller naming one is that run's.
	Recorded map[string]bool
}

// Bounds is the run's window, from its opening to the earlier of its expiry
// and its close, the end excluded. It is not known, and ok is false, when the
// record does not give an opening or an expiry, when it closed before it
// opened, or when its close time and its closed state disagree.
func (w RunWindow) Bounds() (start, end time.Time, ok bool) {
	switch {
	case w.OpenedAt.IsZero(), w.ExpiresAt.IsZero():
		return time.Time{}, time.Time{}, false
	case !w.ClosedAt.IsZero() && w.ClosedAt.Before(w.OpenedAt):
		return time.Time{}, time.Time{}, false
	case w.Closed == w.ClosedAt.IsZero():
		return time.Time{}, time.Time{}, false
	}
	end = w.ExpiresAt
	if !w.ClosedAt.IsZero() && w.ClosedAt.Before(end) {
		end = w.ClosedAt
	}
	return w.OpenedAt, end, true
}

// JoinCaller joins a connection of an egress access log to a run, as ADR-0094
// items 4 and 6 say. Only a connection of the descriptor's own source, whose
// descriptor rests callers on the proxy's authentication and which the agent
// cannot write, is judged, and a 407, the proxy's refusal, or a connection of
// another tenant is Unattributed. One its line authenticates as the run's is
// judged by place; any other is Unnamed unless it is of another project on
// the run's record, names another run on record, or is placed outside the
// run's window.
func JoinCaller(desc *observev1.SourceDescriptor, o *observev1.Observation, run RunWindow) Attribution {
	if refused(desc, o, run) {
		return Unattributed
	}
	named := NamedRun(o)
	own := named != "" && named == run.ID
	ofProject := desc.GetProjectId() == run.Project && o.GetProjectId() == run.Project
	switch {
	case own && !run.Readable:
		return UnknownRun
	case run.Readable && !ofProject:
		return Unattributed
	case own:
		return place(o, run)
	case named != "" && run.Recorded[named]:
		return Unattributed
	case placedOutside(o, run):
		return Unattributed
	}
	return Unnamed
}

// refused reports a line JoinCaller never counts: not a connection of the
// descriptor's own admitted source, a 407, or another tenant's.
func refused(desc *observev1.SourceDescriptor, o *observev1.Observation, run RunWindow) bool {
	return !egressConnection(desc, o) || !admitted(desc) || o.GetConnection().GetHttpStatus() == 407 ||
		desc.GetTenantId() != run.Tenant || o.GetTenantId() != run.Tenant
}

// NamedRun is the well-formed run id a connection's line names as its caller
// when it was imported under a descriptor that authenticates its callers and
// that the agent cannot write, or "" when it names none.
func NamedRun(o *observev1.Observation) string {
	if c := o.GetConnection().GetCaller(); lineTrusted(o) && ValidRunID(c) {
		return c
	}
	return ""
}

// place is where the run's own connection falls against the window its
// record gives.
func place(o *observev1.Observation, run RunWindow) Attribution {
	start, end, ok := run.Bounds()
	if !ok || !o.GetEventTime().IsValid() || o.GetConnection().GetHttpStatus() == 0 {
		return UnknownRun
	}
	if t := o.GetEventTime().AsTime(); !t.Before(start) && t.Before(end) {
		return Attributed
	}
	return OutsideWindow
}

// placedOutside reports a connection whose time the run's whole window, read
// from its record, does not hold.
func placedOutside(o *observev1.Observation, run RunWindow) bool {
	start, end, ok := run.Bounds()
	if !run.Readable || !ok || !o.GetEventTime().IsValid() {
		return false
	}
	t := o.GetEventTime().AsTime()
	return t.Before(start) || !t.Before(end)
}

// egressConnection reports a connection that the descriptor's own egress
// source recorded.
func egressConnection(desc *observev1.SourceDescriptor, o *observev1.Observation) bool {
	return desc.GetKind() == KindEgressAccessLog && RecordKind(o.GetSource()) == KindEgressAccessLog &&
		o.GetSubject().GetKind() == observev1.SubjectKind_SUBJECT_KIND_CONNECTION && o.GetConnection() != nil &&
		o.GetSource().GetSourceId() == desc.GetSourceId()
}

// admitted reports a descriptor that rests its callers on the proxy's
// authentication and a source the agent cannot write, whether or not it maps
// the proxy's status: a connection with none is judged unknown by place.
func admitted(desc *observev1.SourceDescriptor) bool {
	a := AdmitEgressDescriptor(desc)
	return a == EgressAdmitted || a == EgressMapsNoStatus
}

// lineTrusted reports a line imported under such a descriptor: a line
// imported under an earlier one keeps that one's basis and trust, and a line
// with no caller carries basis none whatever the descriptor says.
func lineTrusted(o *observev1.Observation) bool {
	c := o.GetConnection()
	basis := CallerBasisOf(c.GetCallerBasis())
	return TrustOf(o.GetSource().GetTrust()) == observev1.Trust_TRUST_INDEPENDENT &&
		(basis == observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED || (basis == observev1.CallerBasis_CALLER_BASIS_NONE && c.GetCaller() == ""))
}
