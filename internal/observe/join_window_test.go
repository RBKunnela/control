package observe_test

import (
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// TestBoundsKnowsAWindowOnlyGivenWhole: a window is known from its opening to
// the earlier of its expiry and its close; with no opening or expiry, a close
// before the opening, or a close time and a closed state that disagree, it is
// not, and the run's own connection is unknown while one naming no run is
// unnamed.
func TestBoundsKnowsAWindowOnlyGivenWhole(t *testing.T) {
	edit := func(f func(*observe.RunWindow)) observe.RunWindow {
		w := joinWindow()
		f(&w)
		return w
	}
	hour := opened.Add(time.Hour)
	for name, c := range map[string]struct {
		w          observe.RunWindow
		start, end time.Time
		ok         bool
	}{
		"open":                      {joinWindow(), opened, hour, true},
		"closed before expiry":      {edit(func(w *observe.RunWindow) { w.Closed, w.ClosedAt = true, opened.Add(time.Minute) }), opened, opened.Add(time.Minute), true},
		"closed after expiry":       {edit(func(w *observe.RunWindow) { w.Closed, w.ClosedAt = true, opened.Add(2*time.Hour) }), opened, hour, true},
		"closed as it opened":       {edit(func(w *observe.RunWindow) { w.Closed, w.ClosedAt = true, opened }), opened, opened, true},
		"no opening":                {edit(func(w *observe.RunWindow) { w.OpenedAt = time.Time{} }), time.Time{}, time.Time{}, false},
		"no expiry":                 {edit(func(w *observe.RunWindow) { w.ExpiresAt = time.Time{} }), time.Time{}, time.Time{}, false},
		"closed before it opened":   {edit(func(w *observe.RunWindow) { w.Closed, w.ClosedAt = true, opened.Add(-time.Nanosecond) }), time.Time{}, time.Time{}, false},
		"closed with no close time": {edit(func(w *observe.RunWindow) { w.Closed = true }), time.Time{}, time.Time{}, false},
		"open with a close time":    {edit(func(w *observe.RunWindow) { w.ClosedAt = opened.Add(time.Minute) }), time.Time{}, time.Time{}, false},
		"zero":                      {observe.RunWindow{}, time.Time{}, time.Time{}, false},
	} {
		start, end, ok := c.w.Bounds()
		if ok != c.ok || !start.Equal(c.start) || !end.Equal(c.end) {
			t.Errorf("%s: Bounds = %s, %s, %v; want %s, %s, %v", name, start, end, ok, c.start, c.end, c.ok)
		}
		want, unnamedWant := observe.Attributed, observe.Unnamed
		if !c.ok {
			want = observe.UnknownRun
		}
		if !c.start.Before(c.end) && c.ok {
			want, unnamedWant = observe.OutsideWindow, observe.Unattributed
		}
		c.w.ID, c.w.Tenant, c.w.Project, c.w.Readable = joinRun, "tenant-a", "project-a", true
		if got := observe.JoinCaller(joinDescriptor(), joinConnection(0), c.w); got != want {
			t.Errorf("%s: the run's connection is %d, want %d", name, got, want)
		}
		if got := observe.JoinCaller(joinDescriptor(), unnamedConnection("", 0), c.w); got != unnamedWant {
			t.Errorf("%s: a connection naming no run is %d, want %d", name, got, unnamedWant)
		}
	}
}

// unnamedConnection is joinConnection with caller in place of the run's id;
// an empty caller is imported under basis none.
func unnamedConnection(caller string, d time.Duration) *observev1.Observation {
	o := joinConnection(d)
	o.Connection.Caller = caller
	if caller == "" {
		o.Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_NONE
	}
	return o
}

// TestAConnectionNamingNoRunInTheWindowIsUnnamed: a connection the proxy let
// through within the run's window with no caller, or a caller that is not a
// run id, is unnamed; before or at the end of the window, refused by the
// proxy, under a descriptor that does not authenticate or is not independent,
// or of another tenant or project, it is not counted.
func TestAConnectionNamingNoRunInTheWindowIsUnnamed(t *testing.T) {
	for name, caller := range map[string]string{
		"no caller": "", "a dash": "-", "upper case": "run-0123456789ABCDEF0123456789ABCDEF",
		"padded": joinRun + " ", "cut": joinRun[:35], "a name": "alice",
	} {
		if got := observe.JoinCaller(joinDescriptor(), unnamedConnection(caller, time.Minute), joinWindow()); got != observe.Unnamed {
			t.Errorf("%s: JoinCaller = %d, want unnamed", name, got)
		}
	}
	for name, edit := range map[string]func(*observev1.SourceDescriptor, *observev1.Observation){
		"before the window": func(_ *observev1.SourceDescriptor, o *observev1.Observation) {
			o.EventTime = ts("2026-10-04T09:59:59Z")
		},
		"at the window's end": func(_ *observev1.SourceDescriptor, o *observev1.Observation) {
			o.EventTime = ts("2026-10-04T11:00:00Z")
		},
		"refused by the proxy": func(_ *observev1.SourceDescriptor, o *observev1.Observation) { o.Connection.HttpStatus = 407 },
		"another tenant":       func(_ *observev1.SourceDescriptor, o *observev1.Observation) { o.TenantId = "tenant-b" },
		"another project":      func(d *observev1.SourceDescriptor, _ *observev1.Observation) { d.ProjectId = "project-b" },
		"an address basis": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
			d.EgressAccessLog.CallerBasis = observev1.CallerBasis_CALLER_BASIS_ADDRESS
		},
		"self-reported": func(d *observev1.SourceDescriptor, _ *observev1.Observation) {
			d.Trust = observev1.Trust_TRUST_SELF_REPORTED
		},
	} {
		d, o := joinDescriptor(), unnamedConnection("", time.Minute)
		edit(d, o)
		if got := observe.JoinCaller(d, o, joinWindow()); got != observe.Unattributed {
			t.Errorf("%s: JoinCaller = %d, want unattributed", name, got)
		}
	}
}
