package observe_test

import (
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// hidden is each connection of an admitted source that names no run it can
// show is another's: no caller, a caller that is no run id, a line imported
// under a descriptor that did not authenticate or under a trust the agent
// could write, and a well-formed id of a run no record holds.
var hidden = map[string]func(*observev1.Observation){
	"no caller": func(o *observev1.Observation) {
		o.Connection.Caller, o.Connection.CallerBasis = "", observev1.CallerBasis_CALLER_BASIS_NONE
	},
	"a dash": func(o *observev1.Observation) { o.Connection.Caller = "-" },
	"imported under basis none naming the run": func(o *observev1.Observation) {
		o.Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_NONE
	},
	"imported under basis address": func(o *observev1.Observation) {
		o.Connection.Caller, o.Connection.CallerBasis = "10.0.0.5:4711", observev1.CallerBasis_CALLER_BASIS_ADDRESS
	},
	"imported self-reported naming the run": func(o *observev1.Observation) {
		o.Source.Trust = observev1.Trust_TRUST_SELF_REPORTED
	},
	"imported self-reported naming a run on record": func(o *observev1.Observation) {
		o.Source.Trust, o.Connection.Caller = observev1.Trust_TRUST_SELF_REPORTED, otherRun
	},
	"a run no record holds": func(o *observev1.Observation) { o.Connection.Caller = "run-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" },
}

// TestNothingAnAdmittedSourceLetThroughVanishes: each hidden connection is
// unnamed within the run's window, with no time, under a window its record
// does not give whole and with the record unread; only a time its whole
// window places outside it, a 407 or another tenant leaves it uncounted.
func TestNothingAnAdmittedSourceLetThroughVanishes(t *testing.T) {
	recorded := func(w observe.RunWindow) observe.RunWindow {
		w.Recorded = map[string]bool{otherRun: true}
		return w
	}
	unread, broken := joinWindow(), joinWindow()
	unread.Readable = false
	broken.Closed = true
	for name, edit := range hidden {
		for _, c := range []struct {
			name string
			run  observe.RunWindow
			at   time.Duration
			edit func(*observev1.Observation)
			want observe.Attribution
		}{
			{"within the window", joinWindow(), time.Minute, nil, observe.Unnamed},
			{"with no time", joinWindow(), time.Minute, func(o *observev1.Observation) { o.EventTime = nil }, observe.Unnamed},
			{"under a window not whole", broken, 2 * time.Hour, nil, observe.Unnamed},
			{"with the record unread", unread, 2 * time.Hour, nil, observe.Unnamed},
			{"before the window", joinWindow(), -time.Nanosecond, nil, observe.Unattributed},
			{"at its end", joinWindow(), time.Hour, nil, observe.Unattributed},
			{"refused", joinWindow(), time.Minute, func(o *observev1.Observation) { o.Connection.HttpStatus = 407 }, observe.Unattributed},
			{"of another tenant", unread, time.Minute, func(o *observev1.Observation) { o.TenantId = "tenant-b" }, observe.Unattributed},
		} {
			o := joinConnection(c.at)
			edit(o)
			if c.edit != nil {
				c.edit(o)
			}
			if got := observe.JoinCaller(joinDescriptor(), o, recorded(c.run)); got != c.want {
				t.Errorf("%s, %s: JoinCaller = %d, want %d", name, c.name, got, c.want)
			}
		}
	}
}

// TestACallerOfAnotherRunOnRecordIsThatRuns: a well-formed id of another run
// whose record the runs directory holds is that run's, inside the window or
// not, with the run's record read or not; one no record holds is unnamed.
func TestACallerOfAnotherRunOnRecordIsThatRuns(t *testing.T) {
	unread, broken := joinWindow(), joinWindow()
	unread.Readable = false
	broken.Closed = true
	for _, run := range []observe.RunWindow{joinWindow(), unread, broken} {
		o := joinConnection(time.Minute)
		o.Connection.Caller = otherRun
		if got := observe.JoinCaller(joinDescriptor(), o, run); got != observe.Unnamed {
			t.Errorf("readable %v, closed %v, no record of it: JoinCaller = %d, want unnamed", run.Readable, run.Closed, got)
		}
		run.Recorded = map[string]bool{otherRun: true, joinRun: true}
		if got := observe.JoinCaller(joinDescriptor(), o, run); got != observe.Unattributed {
			t.Errorf("readable %v, closed %v, on record: JoinCaller = %d, want unattributed", run.Readable, run.Closed, got)
		}
	}
	run := joinWindow()
	run.Recorded = map[string]bool{joinRun: true}
	if got := observe.JoinCaller(joinDescriptor(), joinConnection(time.Minute), run); got != observe.Attributed {
		t.Errorf("the run's own id in the set: JoinCaller = %d, want attributed", got)
	}
}

// TestAWindowOfNoRunIDOwnsNoConnection: a window whose id is empty or not a
// run id is no run a line can name, so a connection with no caller or with
// that id is unnamed, never the window's.
func TestAWindowOfNoRunIDOwnsNoConnection(t *testing.T) {
	for _, id := range []string{"", "-"} {
		run := joinWindow()
		run.ID = id
		o := joinConnection(time.Minute)
		o.Connection.Caller = id
		if id == "" {
			o.Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_NONE
		}
		unread := run
		unread.Readable = false
		for _, w := range []observe.RunWindow{run, unread} {
			if got := observe.JoinCaller(joinDescriptor(), o, w); got != observe.Unnamed {
				t.Errorf("window id %q, readable %v: JoinCaller = %d, want unnamed", id, w.Readable, got)
			}
		}
	}
}
