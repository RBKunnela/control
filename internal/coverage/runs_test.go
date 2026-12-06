package coverage_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/observe"
)

const (
	runA = "run-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	runB = "run-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	runC = "run-cccccccccccccccccccccccccccccccc"
)

// joinedSource is an egress source that authenticates its callers, that the
// agent cannot write and that maps the proxy's status, live ten seconds ago.
func joinedSource(id string, records ...*observev1.Record) coverage.Source {
	s := egressSource(id, independent, 10*time.Second, records...)
	s.Descriptor.EgressAccessLog = &observev1.EgressAccessLog{CallerBasis: observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED,
		Fields: &observev1.EgressFields{Status: "response_code"}}
	return s
}

// call is a connection to api.example.com by source whose authenticated
// caller is caller, at offset from now, with the proxy's status; an empty
// caller has basis none, as the importer writes it.
func call(source, caller string, offset time.Duration, status uint32) *observev1.Record {
	r := conn(source, "api.example.com", 443)
	o := r.GetObservation()
	o.EventTime = at(offset)
	o.Connection.Caller, o.Connection.HttpStatus = caller, status
	o.Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED
	if caller == "" {
		o.Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_NONE
	}
	return r
}

// window is run id's window in tenant t1 and project p1, open from an hour
// before now to an hour after.
func window(id string) observe.RunWindow {
	return observe.RunWindow{ID: id, Tenant: "t1", Project: "p1", OpenedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Readable: true}
}

func windows(w ...observe.RunWindow) *coverage.Runs {
	out := &coverage.Runs{Windows: map[string]observe.RunWindow{}}
	for _, x := range w {
		out.Windows[x.ID] = x
	}
	return out
}

// runRows maps the egress inventory with sources and runs, and returns the
// rows between the path's lines and the standing row, and the exit status.
func runRows(t *testing.T, runs *coverage.Runs, sources ...coverage.Source) ([]string, int) {
	t.Helper()
	r := mustMap(t, coverage.Input{Inventory: egressInventory(t, "api.example.com", "api.example.com"), Sources: sources, Runs: runs})
	l := r.Lines()
	if len(l) < 3 || l[len(l)-1] != coverage.UndeclaredRow {
		t.Fatalf("lines:\n%s", joined(l))
	}
	return l[2 : len(l)-1], coverage.ExitStatus(r, nil)
}

func runRow(run, source string, attributed, outside, unknown int) string {
	return fmt.Sprintf("egress of run %s by %s: %d attributed, %d outside the window, %d of unknown run; no plane decides egress",
		run, source, attributed, outside, unknown)
}

func noRunRow(source string, unattributed, unnamed int) string {
	return fmt.Sprintf("egress by %s not of a run: %d unattributed, %d naming no run; no plane decides egress", source, unattributed, unnamed)
}

// TestCoverageCountsEachConnectionAgainstTheRunItsCallerNames: each
// connection of a joined source is joined to the run its caller names. A run
// with attributed and outside-window connections alone leaves the status
// covered; a caller with no readable record, a status the proxy did not log,
// a caller not looked up, no caller and a line not imported to authenticate,
// whatever window its caller would name, put the map in doubt; a 407 and a
// run of another tenant or project are unattributed and do not.
func TestCoverageCountsEachConnectionAgainstTheRunItsCallerNames(t *testing.T) {
	otherTenant, otherProject := window(runC), window(runC)
	otherTenant.Tenant, otherProject.Project = "t2", "p2"
	untrusted := call("e1", runA, -time.Minute, 200)
	untrusted.GetObservation().Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_ADDRESS
	untrustedOutside := call("e1", runA, -2*time.Hour, 200)
	untrustedOutside.GetObservation().Connection.CallerBasis = observev1.CallerBasis_CALLER_BASIS_ADDRESS
	selfReported := call("e1", runA, -2*time.Hour, 200)
	selfReported.GetObservation().Source.Trust = observev1.Trust_TRUST_SELF_REPORTED
	for _, c := range []struct {
		name    string
		runs    *coverage.Runs
		records []*observev1.Record
		want    []string
		exit    int
	}{
		{"attributed and outside", windows(window(runA)),
			[]*observev1.Record{call("e1", runA, -time.Minute, 200), call("e1", runA, -2*time.Hour, 200), call("e1", runA, time.Hour, 503)},
			[]string{runRow(runA, "e1", 1, 2, 0), noRunRow("e1", 0, 0)}, coverage.ExitCovered},
		{"the window's start is in it", windows(window(runA)), []*observev1.Record{call("e1", runA, -time.Hour, 200)},
			[]string{runRow(runA, "e1", 1, 0, 0), noRunRow("e1", 0, 0)}, coverage.ExitCovered},
		{"no record", windows(observe.RunWindow{ID: runB}), []*observev1.Record{call("e1", runB, -time.Minute, 200)},
			[]string{runRow(runB, "e1", 0, 0, 1), noRunRow("e1", 0, 0)}, coverage.ExitGaps},
		{"no status", windows(window(runA)), []*observev1.Record{call("e1", runA, -time.Minute, 0)},
			[]string{runRow(runA, "e1", 0, 0, 1), noRunRow("e1", 0, 0)}, coverage.ExitGaps},
		{"not looked up", windows(), []*observev1.Record{call("e1", runA, -time.Minute, 200)},
			[]string{noRunRow("e1", 0, 1)}, coverage.ExitGaps},
		{"no caller", windows(window(runA)), []*observev1.Record{call("e1", "", -time.Minute, 200)},
			[]string{noRunRow("e1", 0, 1)}, coverage.ExitGaps},
		{"a malformed caller", windows(window(runA)), []*observev1.Record{call("e1", "10.0.0.5:4711", -time.Minute, 200)},
			[]string{noRunRow("e1", 0, 1)}, coverage.ExitGaps},
		{"a line not imported to authenticate", windows(window(runA)), []*observev1.Record{untrusted},
			[]string{noRunRow("e1", 0, 1)}, coverage.ExitGaps},
		{"a line not imported to authenticate, outside the window it names", windows(window(runA)), []*observev1.Record{untrustedOutside},
			[]string{noRunRow("e1", 0, 1)}, coverage.ExitGaps},
		{"a line imported under a writable source, outside the window it names", windows(window(runA)), []*observev1.Record{selfReported},
			[]string{noRunRow("e1", 0, 1)}, coverage.ExitGaps},
		{"a 407", windows(window(runA)), []*observev1.Record{call("e1", runA, -time.Minute, 407)},
			[]string{noRunRow("e1", 1, 0)}, coverage.ExitCovered},
		{"a 407 naming a run with no record", windows(observe.RunWindow{ID: runB}), []*observev1.Record{call("e1", runB, -time.Minute, 407)},
			[]string{noRunRow("e1", 1, 0)}, coverage.ExitCovered},
		{"another tenant", windows(otherTenant), []*observev1.Record{call("e1", runC, -time.Minute, 200)},
			[]string{noRunRow("e1", 1, 0)}, coverage.ExitCovered},
		{"another project", windows(otherProject), []*observev1.Record{call("e1", runC, -time.Minute, 200)},
			[]string{noRunRow("e1", 1, 0)}, coverage.ExitCovered},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows, exit := runRows(t, c.runs, joinedSource("e1", c.records...))
			if joined(rows) != joined(c.want) || exit != c.exit {
				t.Errorf("rows:\n%s\nexit %d; want:\n%s\nexit %d", joined(rows), exit, joined(c.want), c.exit)
			}
		})
	}
}

// TestCoverageJoinsOnlyAnAdmittedEgressSource: an egress source that does
// not authenticate its callers, that the agent could write or that maps no
// status is not joined, says so in one row, and changes no status, though
// its connections name runs it could not place; with no runs directory no
// row is added at all.
func TestCoverageJoinsOnlyAnAdmittedEgressSource(t *testing.T) {
	records := []*observev1.Record{call("e1", runB, -time.Minute, 200), call("e1", "", -time.Minute, 200)}
	for _, c := range []struct {
		name string
		edit func(d *observev1.SourceDescriptor)
		want string
	}{
		{"basis", func(d *observev1.SourceDescriptor) {
			d.EgressAccessLog.CallerBasis = observev1.CallerBasis_CALLER_BASIS_ADDRESS
		}, "does not declare CALLER_BASIS_AUTHENTICATED"},
		{"trust", func(d *observev1.SourceDescriptor) { d.Trust = observev1.Trust_TRUST_SELF_REPORTED }, "does not declare TRUST_INDEPENDENT"},
		{"status", func(d *observev1.SourceDescriptor) { d.EgressAccessLog.Fields = nil },
			"maps no status, so a refused authentication cannot be told from an admitted one"},
	} {
		s := joinedSource("e1", records...)
		c.edit(s.Descriptor)
		rows, exit := runRows(t, windows(observe.RunWindow{ID: runB}), s)
		want := "egress by e1: not joined: " + c.want + "; no plane decides egress"
		if len(rows) != 1 || rows[0] != want || exit != coverage.ExitCovered {
			t.Errorf("%s: rows:\n%s\nexit %d; want %q and exit 0", c.name, joined(rows), exit, want)
		}
		if got := coverage.JoinedConnections(s); got != nil {
			t.Errorf("%s: %d connections joined, want none", c.name, len(got))
		}
	}
	rows, exit := runRows(t, windows(observe.RunWindow{ID: runB}), joinedSource("e1", records...))
	if want := []string{runRow(runB, "e1", 0, 0, 1), noRunRow("e1", 0, 1)}; joined(rows) != joined(want) || exit != coverage.ExitGaps {
		t.Errorf("admitted: rows:\n%s\nexit %d; want:\n%s\nexit 1", joined(rows), exit, joined(want))
	}
	if rows, exit := runRows(t, nil, joinedSource("e1", records...)); len(rows) != 0 || exit != coverage.ExitCovered {
		t.Errorf("no runs directory: rows:\n%s\nexit %d; want none and exit 0", joined(rows), exit)
	}
}

// TestCoverageRowsRunsInOrderOfIDThenSource: the run rows are by run id, then
// by source in the order given, a source's row only for a run it saw; then
// each egress source's own row in that order, one that saw nothing among them.
// A connection is counted once by its id, one of another source in the log not
// at all, and a source of another kind has no row.
func TestCoverageRowsRunsInOrderOfIDThenSource(t *testing.T) {
	twice := call("e2", runA, -time.Minute, 200)
	foreign := call("e9", runA, -time.Minute, 200)
	rows, _ := runRows(t, windows(window(runA), window(runB)),
		joinedSource("e2", call("e2", runB, -time.Minute, 200), twice, twice, foreign),
		joinedSource("e1", call("e1", runA, -2*time.Hour, 200), call("e1", runA, -time.Minute, 407)),
		joinedSource("e3"), liveSource(independent))
	want := []string{runRow(runA, "e2", 1, 0, 0), runRow(runA, "e1", 0, 1, 0), runRow(runB, "e2", 1, 0, 0),
		noRunRow("e2", 0, 0), noRunRow("e1", 1, 0), noRunRow("e3", 0, 0)}
	if joined(rows) != joined(want) {
		t.Errorf("rows:\n%s\nwant:\n%s", joined(rows), joined(want))
	}
}

// TestCoverageBoundsTheRunRows: 256 run rows are each printed and leave the
// status covered; a 257th is cut, counted in a row of its own, and makes the
// map exit 1.
func TestCoverageBoundsTheRunRows(t *testing.T) {
	if coverage.MaxRunRows != 256 {
		t.Fatalf("MaxRunRows = %d, want 256", coverage.MaxRunRows)
	}
	for _, n := range []int{256, 257} {
		runs := windows()
		var records []*observev1.Record
		for i := range n {
			id := fmt.Sprintf("run-%032x", i)
			runs.Windows[id] = window(id)
			records = append(records, call("e1", id, -time.Minute, 200))
		}
		rows, exit := runRows(t, runs, joinedSource("e1", records...))
		wantRows, wantExit := 257, coverage.ExitCovered
		if n == 257 {
			wantRows, wantExit = 258, coverage.ExitGaps
		}
		if len(rows) != wantRows || exit != wantExit {
			t.Fatalf("%d runs: %d rows, exit %d; want %d rows and exit %d", n, len(rows), exit, wantRows, wantExit)
		}
		if want := runRow(fmt.Sprintf("run-%032x", 255), "e1", 1, 0, 0); rows[255] != want {
			t.Errorf("%d runs: row 256 %q, want %q", n, rows[255], want)
		}
		if n == 257 && rows[256] != "egress of runs: 1 more rows not printed" {
			t.Errorf("257 runs: row 257 %q, want the cut counted", rows[256])
		}
		if last := rows[len(rows)-1]; last != noRunRow("e1", 0, 0) {
			t.Errorf("%d runs: last row %q, want the source's own", n, last)
		}
	}
}

// TestCoverageRefusesAWindowNotOfItsRun: a window under another id than its
// own, or under no run id, is refused rather than joined.
func TestCoverageRefusesAWindowNotOfItsRun(t *testing.T) {
	for name, runs := range map[string]*coverage.Runs{
		"another id":  {Windows: map[string]observe.RunWindow{runA: window(runB)}},
		"no run id":   {Windows: map[string]observe.RunWindow{"10.0.0.5": {ID: "10.0.0.5"}}},
		"an empty id": {Windows: map[string]observe.RunWindow{"": {}}},
	} {
		_, err := coverage.Map(coverage.Input{Inventory: egressInventory(t, "api.example.com", "api.example.com"), Now: now,
			Sources: []coverage.Source{joinedSource("e1")}, Runs: runs})
		if !errors.Is(err, coverage.ErrInput) {
			t.Errorf("%s: Map = %v, want ErrInput", name, err)
		}
	}
}
