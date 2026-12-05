package observe_test

import (
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	joinRun  = "run-0123456789abcdef0123456789abcdef"
	otherRun = "run-ffffffffffffffffffffffffffffffff"
)

var opened = time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)

// joinDescriptor is an egress source that authenticates its callers and that
// the agent cannot write.
func joinDescriptor() *observev1.SourceDescriptor {
	return &observev1.SourceDescriptor{
		SourceId: "egress-proxy", Kind: observe.KindEgressAccessLog, Trust: observev1.Trust_TRUST_INDEPENDENT,
		TenantId: "tenant-a", ProjectId: "project-a",
		EgressAccessLog: &observev1.EgressAccessLog{CallerBasis: observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED},
	}
}

// joinConnection is a connection of joinDescriptor's source whose caller is
// joinRun, made d after the run opened.
func joinConnection(d time.Duration) *observev1.Observation {
	o := fixtureConnection()
	o.EventTime = timestamppb.New(opened.Add(d))
	o.Connection.Caller, o.Connection.CallerBasis = joinRun, observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED
	return o
}

// joinWindow is joinRun's record: open for an hour from opened.
func joinWindow() observe.RunWindow {
	return observe.RunWindow{ID: joinRun, Tenant: "tenant-a", Project: "project-a",
		OpenedAt: opened, ExpiresAt: opened.Add(time.Hour), Readable: true}
}

func TestJoinCallerAtEachEdgeOfTheWindow(t *testing.T) {
	closedEarly := joinWindow()
	closedEarly.Closed, closedEarly.ClosedAt = true, opened.Add(10*time.Minute)
	closedLate := joinWindow()
	closedLate.Closed, closedLate.ClosedAt = true, opened.Add(2*time.Hour)
	for name, c := range map[string]struct {
		run  observe.RunWindow
		at   time.Duration
		want observe.Attribution
	}{
		"before it opened":                  {joinWindow(), -time.Nanosecond, observe.OutsideWindow},
		"the instant it opened":             {joinWindow(), 0, observe.Attributed},
		"within it":                         {joinWindow(), 30 * time.Minute, observe.Attributed},
		"the last instant before expiry":    {joinWindow(), time.Hour - time.Nanosecond, observe.Attributed},
		"the instant it expired":            {joinWindow(), time.Hour, observe.OutsideWindow},
		"closed before expiry, just before": {closedEarly, 10*time.Minute - time.Nanosecond, observe.Attributed},
		"closed before expiry, at close":    {closedEarly, 10 * time.Minute, observe.OutsideWindow},
		"closed before expiry, after":       {closedEarly, 30 * time.Minute, observe.OutsideWindow},
		"closed after expiry, before it":    {closedLate, time.Hour - time.Nanosecond, observe.Attributed},
		"closed after expiry, at expiry":    {closedLate, time.Hour, observe.OutsideWindow},
		"closed after expiry, before close": {closedLate, 90 * time.Minute, observe.OutsideWindow},
	} {
		if got := observe.JoinCaller(joinDescriptor(), joinConnection(c.at), c.run); got != c.want {
			t.Errorf("%s: JoinCaller = %d, want %d", name, got, c.want)
		}
	}
}

// refusals is each reason a connection is not the run's whether or not the
// run's record was read, keyed by name, as an edit of the descriptor or the
// observation: the descriptor cannot name a run, the proxy refused it, or it
// is of another tenant than the run's.
var refusals = map[string]func(*observev1.SourceDescriptor, *observev1.Observation){
	"descriptor of another kind": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
		d.Kind = observe.KindHostProcessEvents
	},
	"observation of another kind": func(_ *observev1.SourceDescriptor, o *observev1.Observation) {
		o.Source.Kind = observe.KindHostProcessEvents
	},
	"observation of the runtime's kind": func(_ *observev1.SourceDescriptor, o *observev1.Observation) { o.Source.Kind = "" },
	"subject not a connection": func(_ *observev1.SourceDescriptor, o *observev1.Observation) {
		o.Subject.Kind = observev1.SubjectKind_SUBJECT_KIND_TOOL
	},
	"no connection":  func(_ *observev1.SourceDescriptor, o *observev1.Observation) { o.Connection = nil },
	"another source": func(_ *observev1.SourceDescriptor, o *observev1.Observation) { o.Source.SourceId = "other-proxy" },
	"descriptor basis address": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
		d.EgressAccessLog.CallerBasis = observev1.CallerBasis_CALLER_BASIS_ADDRESS
	},
	"descriptor basis unspecified": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
		d.EgressAccessLog.CallerBasis = observev1.CallerBasis_CALLER_BASIS_UNSPECIFIED
	},
	"descriptor basis undeclared": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
		d.EgressAccessLog.CallerBasis = 99
	},
	"descriptor self-reported": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
		d.Trust = observev1.Trust_TRUST_SELF_REPORTED
	},
	"descriptor trust undeclared":  func(d *observev1.SourceDescriptor, _ *observev1.Observation) { d.Trust = 99 },
	"status 407":                   func(_ *observev1.SourceDescriptor, o *observev1.Observation) { o.Connection.HttpStatus = 407 },
	"descriptor of another tenant": func(d *observev1.SourceDescriptor, _ *observev1.Observation) { d.TenantId = "tenant-b" },
	"observation of another tenant": func(_ *observev1.SourceDescriptor, o *observev1.Observation) {
		o.TenantId = "tenant-b"
	},
}

// lateRefusals are the reasons judged after the run's record is read: an
// unread record names no project.
var lateRefusals = map[string]func(*observev1.SourceDescriptor, *observev1.Observation){
	"descriptor of another project": func(d *observev1.SourceDescriptor, _ *observev1.Observation) { d.ProjectId = "project-b" },
	"observation of another project": func(_ *observev1.SourceDescriptor, o *observev1.Observation) {
		o.ProjectId = "project-b"
	},
}

// TestJoinCallerRefusesEachReasonBeforeOrAfterTheRecord: every refusal leaves
// a connection of the run's window unattributed. Those of the descriptor, the
// proxy and the tenant precede the run's record, so an unreadable record does
// not make them unknown; the project follows it, since an unread record names
// none, and precedes the event time.
func TestJoinCallerRefusesEachReasonBeforeOrAfterTheRecord(t *testing.T) {
	unread := joinWindow()
	unread.Readable = false
	for name, edit := range refusals {
		for _, run := range []observe.RunWindow{joinWindow(), unread} {
			d, o := joinDescriptor(), joinConnection(time.Minute)
			edit(d, o)
			if got := observe.JoinCaller(d, o, run); got != observe.Unattributed {
				t.Errorf("%s, record readable %v: JoinCaller = %d, want unattributed", name, run.Readable, got)
			}
		}
	}
	for name, edit := range lateRefusals {
		for _, c := range []struct {
			run  observe.RunWindow
			want observe.Attribution
		}{{joinWindow(), observe.Unattributed}, {unread, observe.UnknownRun}} {
			run, want := c.run, c.want
			for _, timed := range []bool{true, false} {
				d, o := joinDescriptor(), joinConnection(time.Minute)
				edit(d, o)
				if !timed {
					o.EventTime = nil
				}
				if got := observe.JoinCaller(d, o, run); got != want {
					t.Errorf("%s, record readable %v, timed %v: JoinCaller = %d, want %d", name, run.Readable, timed, got, want)
				}
			}
		}
	}
	if got := observe.JoinCaller(joinDescriptor(), joinConnection(time.Minute), joinWindow()); got != observe.Attributed {
		t.Fatalf("the unedited connection: JoinCaller = %d, want attributed", got)
	}
}

// TestJoinCallerIsUnknownWhenTheRunCannotPlaceIt: the run's own connection
// with its record unread or pruned, with no event time, or with no status the
// proxy logged, within the window or outside it, is unknown; a status other
// than 407, the proxy's refusal, still attributes.
func TestJoinCallerIsUnknownWhenTheRunCannotPlaceIt(t *testing.T) {
	unread := joinWindow()
	unread.Readable = false
	if got := observe.JoinCaller(joinDescriptor(), joinConnection(time.Minute), unread); got != observe.UnknownRun {
		t.Errorf("record not read: JoinCaller = %d, want unknown", got)
	}
	for name, ts := range map[string]*timestamppb.Timestamp{"none": nil, "invalid": {Seconds: -1 << 62}} {
		o := joinConnection(time.Minute)
		o.EventTime = ts
		if got := observe.JoinCaller(joinDescriptor(), o, joinWindow()); got != observe.UnknownRun {
			t.Errorf("event time %s: JoinCaller = %d, want unknown", name, got)
		}
	}
	for _, at := range []time.Duration{time.Minute, -time.Minute, 2 * time.Hour} {
		o := joinConnection(at)
		o.Connection.HttpStatus = 0
		if got := observe.JoinCaller(joinDescriptor(), o, joinWindow()); got != observe.UnknownRun {
			t.Errorf("no status at %s: JoinCaller = %d, want unknown", at, got)
		}
	}
}

// TestOnly407Refuses: a line records the run's attempt, not its success, so
// within the window any status the proxy logged attributes the connection to
// the run but 407, the proxy refusing its credential.
func TestOnly407Refuses(t *testing.T) {
	for _, c := range []struct {
		status uint32
		want   observe.Attribution
	}{
		{101, observe.Attributed}, {200, observe.Attributed}, {401, observe.Attributed},
		{403, observe.Attributed}, {406, observe.Attributed}, {408, observe.Attributed},
		{502, observe.Attributed}, {407, observe.Unattributed},
	} {
		o := joinConnection(time.Minute)
		o.Connection.HttpStatus = c.status
		if got := observe.JoinCaller(joinDescriptor(), o, joinWindow()); got != c.want {
			t.Errorf("status %d: JoinCaller = %d, want %d", c.status, got, c.want)
		}
	}
}

// TestJoinCallerOfZeroValuesAttributesNothing: the zero window, a nil
// descriptor or observation, and the zero Attribution are no attribution.
func TestJoinCallerOfZeroValuesAttributesNothing(t *testing.T) {
	var zero observe.Attribution
	if zero != observe.Unattributed {
		t.Fatalf("the zero Attribution is %d", zero)
	}
	unnamed := joinConnection(time.Minute)
	unnamed.Connection.Caller = ""
	for name, c := range map[string]struct {
		d   *observev1.SourceDescriptor
		o   *observev1.Observation
		run observe.RunWindow
	}{
		"zero window":            {joinDescriptor(), joinConnection(time.Minute), observe.RunWindow{}},
		"zero window, no caller": {joinDescriptor(), unnamed, observe.RunWindow{}},
		"no descriptor":          {nil, joinConnection(time.Minute), joinWindow()},
		"no observation":         {joinDescriptor(), nil, joinWindow()},
		"zero descriptor":        {&observev1.SourceDescriptor{}, joinConnection(time.Minute), joinWindow()},
		"zero observation":       {joinDescriptor(), &observev1.Observation{}, joinWindow()},
	} {
		if got := observe.JoinCaller(c.d, c.o, c.run); got != observe.Unattributed {
			t.Errorf("%s: JoinCaller = %d, want unattributed", name, got)
		}
	}
	readable := observe.RunWindow{ID: joinRun, Tenant: "tenant-a", Project: "project-a", Readable: true}
	if got := observe.JoinCaller(joinDescriptor(), joinConnection(time.Minute), readable); got != observe.UnknownRun {
		t.Errorf("a readable window with no times: JoinCaller = %d, want unknown", got)
	}
}
