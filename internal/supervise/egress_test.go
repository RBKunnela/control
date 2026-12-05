package supervise_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/supervise"
	"google.golang.org/protobuf/encoding/protojson"
)

const egressKind = "egress-access-log"

// conn is one connection an egress proxy logged, by default of runID's
// authenticated caller, to api.example.com on port 443 with status 200;
// statusless drops the status and nameless the caller.
type conn struct {
	id, host, caller, source string
	status                   uint32
	at                       time.Duration
	statusless, nameless     bool
}

func (c conn) obs() *observev1.Observation {
	o := c.named()
	if c.statusless {
		o.Connection.HttpStatus = 0
	}
	if c.nameless {
		o.Connection.Caller, o.Connection.CallerBasis = "", observev1.CallerBasis_CALLER_BASIS_NONE
	}
	return o
}

func (c conn) named() *observev1.Observation {
	return &observev1.Observation{
		SchemaVersion: "0.3", ObservationId: c.id, TenantId: tenant, ProjectId: proj,
		Source:    &observev1.SourceRef{SourceId: pick(c.source, "egress-a"), Trust: observev1.Trust_TRUST_INDEPENDENT, Kind: egressKind},
		EventTime: at(c.at), Stage: observev1.Stage_STAGE_INDIRECT,
		Subject:     &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_CONNECTION, Name: pick(c.host, "api.example.com")},
		Correlation: &observev1.Correlation{Basis: observev1.Basis_BASIS_NONE},
		Connection: &observev1.Connection{Port: 443, HttpStatus: max(c.status, 200), Caller: pick(c.caller, runID),
			CallerBasis: observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED},
	}
}

// egressSource is an authenticating proxy's log the agent cannot write,
// named id, heard an hour after t0.
func egressSource(id string, conns ...conn) supervise.Source {
	s := source()
	s.SourceID, s.Kind = id, egressKind
	s.Trust, s.CallerBasis, s.MapsStatus = observev1.Trust_TRUST_INDEPENDENT, observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED, true
	for _, c := range conns {
		c.source = id
		s.Observations = append(s.Observations, c.obs())
	}
	return s
}

// opened is runID opened a minute before t0 for an hour.
func opened() supervise.Run {
	return supervise.Run{ID: runID, Tenant: tenant, OpenedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(time.Hour)}
}

// egressEvaluate supervises run over the conforming calls with sources,
// childRun's record looked up and found.
func egressEvaluate(t *testing.T, run supervise.Run, sources ...supervise.Source) *supervise.Result {
	t.Helper()
	return evaluate(t, supervise.Input{Procedure: procWith(t), Run: run, Exports: []supervise.Export{export(conforming()...)},
		Sources: sources, Recorded: []string{childRun}})
}

// listed is each entry's source, counts and listed connections, spelled out.
func listed(res *supervise.Result) []string {
	var out []string
	for _, e := range res.Report.GetEgress() {
		var ids []string
		for _, c := range e.GetConnections() {
			ids = append(ids, fmt.Sprintf("%s %s:%d %s", c.GetObservationId(), c.GetHost(), c.GetPort(),
				c.GetEventTime().AsTime().Sub(t0)))
		}
		unnamed := ""
		if e.GetUnnamed() > 0 {
			unnamed = fmt.Sprintf(" unnamed %d", e.GetUnnamed())
		}
		out = append(out, fmt.Sprintf("%s attributed %d outside %d unknown %d%s [%s]", e.GetSourceId(), e.GetAttributed(),
			e.GetOutsideWindow(), e.GetUnknownRun(), unnamed, strings.Join(ids, ", ")))
	}
	return out
}

// TestAnAuthenticatingEgressSourceListsTheRunsConnections: each egress
// source given has its entry, in the order given, one that saw nothing of
// the run included; the run's connections within its window are listed by
// time, then id, each id once; one outside the window is counted apart; one
// of another run, or one the proxy refused to authenticate, is not the run's.
// The connections are not counted among the observations read.
func TestAnAuthenticatingEgressSourceListsTheRunsConnections(t *testing.T) {
	a := egressSource("egress-a",
		conn{id: "obs-c1", at: 5 * time.Minute},
		conn{id: "obs-c2", host: "pay.example.com", at: 2 * time.Minute},
		conn{id: "obs-c0", at: 2 * time.Minute},
		conn{id: "obs-c1", at: 5 * time.Minute},
		conn{id: "obs-other", caller: childRun, at: 3 * time.Minute},
		conn{id: "obs-refused", status: 407, at: 3 * time.Minute},
		conn{id: "obs-late", at: 2 * time.Hour},
		conn{id: "obs-early", at: -2 * time.Minute},
	)
	res := egressEvaluate(t, opened(), a, source(), egressSource("egress-b", conn{id: "obs-b", caller: childRun}))
	want := []string{
		"egress-a attributed 3 outside 2 unknown 0 [obs-c0 api.example.com:443 2m0s, obs-c2 pay.example.com:443 2m0s, obs-c1 api.example.com:443 5m0s]",
		"egress-b attributed 0 outside 0 unknown 0 []",
	}
	if got := listed(res); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("egress\n got %q\nwant %q", got, want)
	}
	if v := res.Report.GetSchemaVersion(); v != "0.3" {
		t.Errorf("a report naming egress is %q, want 0.3", v)
	}
	if n := res.Report.GetRead().GetObservationsLeftOut(); len(n) != 0 {
		t.Errorf("connections counted as left out: %v", n)
	}
	if rules(res)["STEP_OUTSIDE_PROCEDURE"] != checked {
		t.Errorf("a source that saw the run's connections puts it in doubt: %s", rules(res)["STEP_OUTSIDE_PROCEDURE"])
	}
}

// TestAConnectionInARuntimeSourceIsLeftOutAsBefore: only an egress source's
// connections are joined; one a source of spans holds is left out, named.
func TestAConnectionInARuntimeSourceIsLeftOutAsBefore(t *testing.T) {
	s := source()
	s.Observations = append(s.Observations, conn{id: "obs-c1", source: "s1"}.obs())
	res := egressEvaluate(t, opened(), s)
	if n := res.Report.GetRead().GetObservationsLeftOut(); fmt.Sprint(n) != "map[basis not claimed:1]" {
		t.Errorf("left out %v, want the connection counted", n)
	}
	if res.Report.GetEgress() != nil || res.Report.GetSchemaVersion() != "0.1" {
		t.Errorf("a report of no egress source is %s with %v", res.Report.GetSchemaVersion(), res.Report.GetEgress())
	}
}

// TestTheWindowIsTheRecordsWhole: a run closed before its expiry ends its
// window there, one closed after ends it at expiry; a run whose record does
// not give its window whole, or whose close disagrees with it, or whose
// project nothing names, places none of its connections, and that puts the
// rules that read a source's reports in doubt.
func TestTheWindowIsTheRecordsWhole(t *testing.T) {
	conns := []conn{{id: "obs-c1", at: 2 * time.Minute}, {id: "obs-c2", at: 50 * time.Minute}}
	closedEarly, closedLate := opened(), opened()
	closedEarly.Closed, closedEarly.ClosedAt = true, t0.Add(10*time.Minute)
	closedLate.Closed, closedLate.ClosedAt = true, t0.Add(2*time.Hour)
	noOpen, noExpiry, closedUntimed, timedOpen := opened(), opened(), opened(), opened()
	noOpen.OpenedAt, noExpiry.ExpiresAt = time.Time{}, time.Time{}
	closedUntimed.Closed = true
	timedOpen.ClosedAt = t0.Add(10 * time.Minute)
	closedBeforeOpen := opened()
	closedBeforeOpen.Closed, closedBeforeOpen.ClosedAt = true, closedBeforeOpen.OpenedAt.Add(-time.Nanosecond)
	const unplaced = `source "egress-a" is in doubt: a connection whose caller is the run could not be placed in the run's window`
	for name, c := range map[string]struct {
		run   supervise.Run
		want  string
		doubt bool
	}{
		"open":                          {opened(), "egress-a attributed 2 outside 0 unknown 0", false},
		"closed before expiry":          {closedEarly, "egress-a attributed 1 outside 1 unknown 0", false},
		"closed after expiry":           {closedLate, "egress-a attributed 2 outside 0 unknown 0", false},
		"no opening":                    {noOpen, "egress-a attributed 0 outside 0 unknown 2", true},
		"no expiry":                     {noExpiry, "egress-a attributed 0 outside 0 unknown 2", true},
		"closed with no time":           {closedUntimed, "egress-a attributed 0 outside 0 unknown 2", true},
		"closed before it opened":       {closedBeforeOpen, "egress-a attributed 0 outside 0 unknown 2", true},
		"open with a close time":        {timedOpen, "egress-a attributed 0 outside 0 unknown 2", true},
		"no window at all":              {supervise.Run{ID: runID, Tenant: tenant}, "egress-a attributed 0 outside 0 unknown 2", true},
		"closed before expiry, no time": {func() supervise.Run { r := closedEarly; r.ClosedAt = time.Time{}; return r }(), "egress-a attributed 0 outside 0 unknown 2", true},
	} {
		t.Run(name, func(t *testing.T) {
			res := egressEvaluate(t, c.run, egressSource("egress-a", conns...))
			got := listed(res)
			if len(got) != 1 || !strings.HasPrefix(got[0], c.want+" [") {
				t.Fatalf("egress %q, want %q", got, c.want)
			}
			for _, rule := range []string{"STEP_OUTSIDE_PROCEDURE"} {
				if doubted := strings.Contains(rules(res)[rule], unplaced); doubted != c.doubt {
					t.Errorf("%s is %s; want in doubt %v", rule, rules(res)[rule], c.doubt)
				}
			}
		})
	}
	other := conforming()
	for i := range other {
		other[i].run = outsiderRun
	}
	res := evaluate(t, supervise.Input{Procedure: procWith(t), Run: opened(), Exports: []supervise.Export{export(other...)},
		Sources: []supervise.Source{egressSource("egress-a", conns...)}})
	if got := listed(res); len(got) != 1 || !strings.HasPrefix(got[0], "egress-a attributed 0 outside 0 unknown 2 [") {
		t.Errorf("a run whose project nothing names: egress %q", got)
	}
	recorded := opened()
	recorded.Project = proj
	res = evaluate(t, supervise.Input{Procedure: procWith(t), Run: recorded, Exports: []supervise.Export{export(other...)},
		Sources: []supervise.Source{egressSource("egress-a", conns...)}})
	if got := listed(res); len(got) != 1 || !strings.HasPrefix(got[0], "egress-a attributed 2 outside 0 unknown 0 [") {
		t.Errorf("a run whose record names its project: egress %q", got)
	}
}

// TestTheReportListsSixConnectionsAndCountsEveryOne: at the bound every
// connection is listed; past it the earliest six are, and the count stays
// exact.
func TestTheReportListsSixConnectionsAndCountsEveryOne(t *testing.T) {
	if supervise.MaxListedConnections != 6 {
		t.Fatalf("MaxListedConnections is %d", supervise.MaxListedConnections)
	}
	for _, c := range []struct {
		n    int
		want uint64
	}{{6, 6}, {7, 7}, {40, 40}} {
		n := c.n
		var conns []conn
		for i := n - 1; i >= 0; i-- {
			conns = append(conns, conn{id: fmt.Sprintf("obs-%02d", i), at: time.Duration(i) * time.Second})
		}
		res := egressEvaluate(t, opened(), egressSource("egress-a", conns...))
		e := res.Report.GetEgress()[0]
		var ids []string
		for _, c := range e.GetConnections() {
			ids = append(ids, c.GetObservationId())
		}
		if e.GetAttributed() != c.want || strings.Join(ids, " ") != "obs-00 obs-01 obs-02 obs-03 obs-04 obs-05" {
			t.Errorf("%d connections: attributed %d, listed %v", n, e.GetAttributed(), ids)
		}
	}
}

// TestEgressSourcesAreAdmittedOnlyAuthenticatingAndIndependent: an egress
// source is read only when it declares both what attributing a connection
// needs, and the refusal names what it lacks; at most four are read.
func TestEgressSourcesAreAdmittedOnlyAuthenticatingAndIndependent(t *testing.T) {
	const tail = `, so its connections name no run; supervise reads none`
	for name, c := range map[string]struct {
		trust observev1.Trust
		basis observev1.CallerBasis
		want  string
	}{
		"address basis":          {observev1.Trust_TRUST_INDEPENDENT, observev1.CallerBasis_CALLER_BASIS_ADDRESS, `does not declare CALLER_BASIS_AUTHENTICATED`},
		"no basis":               {observev1.Trust_TRUST_INDEPENDENT, observev1.CallerBasis_CALLER_BASIS_NONE, `does not declare CALLER_BASIS_AUTHENTICATED`},
		"an undeclared basis":    {observev1.Trust_TRUST_INDEPENDENT, 9, `does not declare CALLER_BASIS_AUTHENTICATED`},
		"self-reported":          {observev1.Trust_TRUST_SELF_REPORTED, observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED, `does not declare TRUST_INDEPENDENT`},
		"an undeclared trust":    {9, observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED, `does not declare TRUST_INDEPENDENT`},
		"neither":                {observev1.Trust_TRUST_SELF_REPORTED, observev1.CallerBasis_CALLER_BASIS_ADDRESS, `declares neither CALLER_BASIS_AUTHENTICATED nor TRUST_INDEPENDENT`},
		"neither, both unstated": {0, 0, `declares neither CALLER_BASIS_AUTHENTICATED nor TRUST_INDEPENDENT`},
	} {
		s := egressSource("egress-a")
		s.Trust, s.CallerBasis = c.trust, c.basis
		_, err := supervise.Evaluate(supervise.Input{Procedure: procWith(t), Run: opened(), Exports: []supervise.Export{export(conforming()...)},
			Sources: []supervise.Source{source(), s}})
		want := `supervise: input refused: source "egress-a" is of kind "egress-access-log" and ` + c.want + tail
		if !errors.Is(err, supervise.ErrInput) || err.Error() != want {
			t.Errorf("%s: Evaluate = %v, want %q", name, err, want)
		}
	}
	var sources []supervise.Source
	for i := range 5 {
		sources = append(sources, egressSource(fmt.Sprintf("egress-%d", i)))
		_, err := supervise.Evaluate(supervise.Input{Procedure: procWith(t), Run: opened(), Exports: []supervise.Export{export(conforming()...)},
			Sources: append([]supervise.Source{source()}, sources...)})
		switch {
		case i < 4 && err != nil:
			t.Errorf("%d egress sources: %v", i+1, err)
		case i == 4 && (!errors.Is(err, supervise.ErrInput) || err.Error() != "supervise: input refused: 5 egress sources are given, bound 4"):
			t.Errorf("5 egress sources: %v", err)
		}
	}
}

// TestAnEgressSourcesDoubtIsTheRunsDoubt: a refused line names no caller
// anyone read, so with the run's own connection beside it the run is in
// doubt; a lapsed egress source is named silent like any source.
func TestAnEgressSourcesDoubtIsTheRunsDoubt(t *testing.T) {
	refused := egressSource("egress-a", conn{id: "obs-c1", at: 2 * time.Minute})
	refused.EveryRunDoubted = true
	res := egressEvaluate(t, opened(), refused)
	const why = `source "egress-a" is in doubt: an import refused a copy that may be a call of a run judged`
	for _, rule := range []string{"STEP_OUTSIDE_PROCEDURE"} {
		if got := rules(res)[rule]; !strings.HasPrefix(got, "RULE_STATE_NOT_CHECKED:") || !strings.Contains(got, why) {
			t.Errorf("%s is %q, want not checked: %s", rule, got, why)
		}
	}
	if got := listed(res); len(got) != 1 || !strings.HasPrefix(got[0], "egress-a attributed 1 outside 0 unknown 0 [obs-c1") {
		t.Errorf("egress %q", got)
	}
	lapsed := egressSource("egress-a", conn{id: "obs-c1", at: 2 * time.Minute})
	lapsed.LastHeard = t0.Add(-time.Hour)
	res = egressEvaluate(t, opened(), lapsed)
	var named []string
	for _, s := range res.Report.GetSourcesInDoubt() {
		named = append(named, s.GetSourceId()+" "+s.GetState().String())
	}
	if fmt.Sprint(named) != "[egress-a SOURCE_STATE_SILENT]" || fmt.Sprint(res.Silent) != "[egress-a]" {
		t.Errorf("sources in doubt %v, silent %v", named, res.Silent)
	}
}

// TestAChildsConnectionIsNotTheSupervisedRuns: under inherit a child's
// connections are neither listed nor counted for the root.
func TestAChildsConnectionIsNotTheSupervisedRuns(t *testing.T) {
	tree := family()
	tree[0].OpenedAt, tree[0].ExpiresAt = t0.Add(-time.Minute), t0.Add(time.Hour)
	res := treeEvaluate(t, supervise.Input{Procedure: inheritProc(t), Tree: tree, Exports: []supervise.Export{export(conforming()...)},
		Sources: []supervise.Source{egressSource("egress-a", conn{id: "obs-root", at: time.Minute}, conn{id: "obs-child", caller: childRun, at: time.Minute})}})
	if got := listed(res); fmt.Sprint(got) != "[egress-a attributed 1 outside 0 unknown 0 [obs-root api.example.com:443 1m0s]]" {
		t.Errorf("egress %q:\n%s", got, protojson.Format(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: res.Report}}))
	}
}
