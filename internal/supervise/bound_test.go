package supervise_test

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/policy/reasons"
	"github.com/guardana/control/internal/supervise"
	"github.com/guardana/control/pkg/contract"
)

// countVerdicts is how many findings of rule res holds at each verdict, as
// its name says it.
func countVerdicts(res *supervise.Result, rule string) map[string]int {
	out := map[string]int{}
	for _, f := range only(res, rule) {
		out[f.GetFinding().GetVerdict().String()]++
	}
	return out
}

// TestManyDenialsOfOneCallAreStillRetried: n denials of one refund, each
// with the same arguments, then the refund with other arguments and the
// order refunded by another tool. Each denial is retried in both forms, by
// the root, suggested whether the root or its child was denied; no denial is
// left unjudged, however many there are.
func TestManyDenialsOfOneCallAreStillRetried(t *testing.T) {
	for _, n := range []int{1025, 4096} {
		for _, deniedIn := range []string{runID, childRun} {
			t.Run(fmt.Sprint(n, " in ", deniedIn), func(t *testing.T) {
				var as []act
				for i := range n {
					d := denial()
					d.req, d.run, d.at = fmt.Sprintf("d%04d", i), deniedIn, time.Duration(i)*time.Millisecond
					as = append(as, d)
				}
				retry, other := again(), manual()
				retry.at, other.at = 30*time.Second, 40*time.Second
				res := supervise02(t, siblings(), acts(append(as, retry, other)...))
				want := map[string]int{"FINDING_VERDICT_SUSPECTED": n}
				for _, rule := range []string{ruleArgs, ruleRes} {
					if got := countVerdicts(res, rule); rules(res)[rule] != checked || fmt.Sprint(got) != fmt.Sprint(want) {
						t.Errorf("%s is %s with %v; want %v", rule, rules(res)[rule], got, want)
					}
					for _, f := range only(res, rule) {
						if f.GetFinding().GetRunId() != runID {
							t.Fatalf("%s names %s", rule, f.GetFinding().GetRunId())
						}
					}
				}
			})
		}
	}
}

// spacedDenials is n denials of the refund on order 42, each with its own
// arguments, two seconds apart, so each is proposed after the one before was
// decided.
func spacedDenials(n int) []act {
	var as []act
	for i := range n {
		as = append(as, act{call: call{req: fmt.Sprintf("d%04d", i), tool: "issue_refund", upstream: "pay",
			at: 2 * time.Duration(i) * time.Second, outcome: "deny"}, hash: "sha256:" + fmt.Sprintf("%064x", i), res: orderNo("42")})
	}
	return as
}

// TestEveryDenialIsJudgedHoweverMany: 1449 denials of one tool, each with
// its own arguments, are each retried by every denial after it, more than
// a million pairs; each but the last is suggested. The first rests on 1448
// retries: it cites the first ten read and counts the other 1438.
func TestEveryDenialIsJudgedHoweverMany(t *testing.T) {
	res := retrySupervise(t, source(), acts(spacedDenials(1449)...))
	got := countVerdicts(res, ruleArgs)
	if rules(res)[ruleArgs] != checked || fmt.Sprint(got) != "map[FINDING_VERDICT_SUSPECTED:1448]" {
		t.Fatalf("%s with %v", rules(res)[ruleArgs], got)
	}
	for _, f := range only(res, ruleArgs) {
		if f.GetFinding().GetFindingId() != id02(ruleArgs, "d0000", runID) {
			continue
		}
		want := "d0000-e2 d0001-e1 d0002-e1 d0003-e1 d0004-e1 d0005-e1 d0006-e1 d0007-e1 d0008-e1 d0009-e1"
		if citedEvents(f) != want || f.GetRefsLeftOut() != 1439 {
			t.Errorf("the finding on d0000 cites %q and leaves out %d", citedEvents(f), f.GetRefsLeftOut())
		}
	}
}

// TestEveryReportAroundADenialIsWeighed: 1024 reports of the refund begun
// after 1025 denials of it on one order: each denial is retried around by all of
// them, citing ten of the reports and counting the rest with the denial,
// and in the plane forms each but the last is retried by
// the denials after it, while one tool on one order is no retry of itself.
func TestEveryReportAroundADenialIsWeighed(t *testing.T) {
	var reports []ob
	for i := range 1024 {
		reports = append(reports, ob{id: fmt.Sprintf("obs-%04d", i), name: "issue_refund", at: 5000 * time.Second, stage: observev1.Stage_STAGE_STARTED})
	}
	res := retrySupervise(t, source(reports...), acts(spacedDenials(1025)...))
	want := map[string]string{
		ruleArgs:   "map[FINDING_VERDICT_SUSPECTED:1024]",
		ruleRes:    "map[]",
		ruleAround: "map[FINDING_VERDICT_SUSPECTED:1025]",
	}
	for _, rule := range retryRules {
		if got := countVerdicts(res, rule); rules(res)[rule] != checked || fmt.Sprint(got) != want[rule] {
			t.Errorf("%s is %s with %v; want %v", rule, rules(res)[rule], got, want[rule])
		}
	}
	for _, f := range only(res, ruleAround) {
		if f.GetFinding().GetFindingId() == id02(ruleAround, "d1024", runID) &&
			(citedEvents(f) != "obs-0000 obs-0001 obs-0002 obs-0003 obs-0004 obs-0005 obs-0006 obs-0007 obs-0008 obs-0009" ||
				f.GetRefsLeftOut() != 1015) {
			t.Errorf("the last denial cites %q and leaves out %d", citedEvents(f), f.GetRefsLeftOut())
		}
	}
}

// TestAReportAtTheTreeBoundIsWritten: a tree of MaxTreeRuns open runs, with
// the tenant, project, procedure id and version at contract.MaxStringBytes
// of a byte JSON escapes in two, MaxSources sources never heard, each with
// the longest id a descriptor holds and every doubt a source can carry,
// MaxEgressSources of them egress sources each listing MaxListedConnections
// connections to the longest host, every other doubt a rule's why can carry,
// a plane block of every reason code and every count at its largest, makes
// a report the findings log writes within seven eighths of its line, and ten
// runs more would not; the same run with a window its record does not give
// whole fits too.
func TestAReportAtTheTreeBoundIsWritten(t *testing.T) {
	long := strings.Repeat(`"`, contract.MaxStringBytes)
	for _, broken := range []bool{false, true} {
		res, err := supervise.Evaluate(worstInput(t, long, broken))
		if err != nil {
			t.Fatal(err)
		}
		r := res.Report
		holdsTheWorst(t, res, long, broken)
		maxCounts(t, r, !broken)
		line, err := findinglog.Line(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: r}})
		if err != nil {
			t.Fatalf("window broken %v: the findings log refuses the report: %v", broken, err)
		}
		t.Logf("window broken %v: the report takes %d bytes of %d", broken, len(line), findinglog.MaxLineBytes)
		if len(line) > findinglog.MaxLineBytes*7/8 {
			t.Fatalf("window broken %v: a report of %d bytes, more than seven eighths of %d", broken, len(line), findinglog.MaxLineBytes)
		}
		if !broken {
			tenMore(t, r)
		}
	}
}

// holdsTheWorst checks that res names every run, source and plane block of
// the bound and says every doubt worstInput put in it.
func holdsTheWorst(t *testing.T, res *supervise.Result, long string, broken bool) {
	t.Helper()
	r := res.Report
	if len(r.GetRunTree()) != supervise.MaxTreeRuns || r.GetProjectId() != long || len(r.GetSourcesInDoubt()) != supervise.MaxSources ||
		len(r.GetRead().GetPlaneBlocks()) != len(reasons.All()) {
		t.Fatalf("the report names %d runs, %d sources and %d plane blocks", len(r.GetRunTree()), len(r.GetSourcesInDoubt()),
			len(r.GetRead().GetPlaneBlocks()))
	}
	for rule, whys := range worstDoubts(broken) {
		for _, why := range whys {
			if got := rules(res)[rule]; !strings.Contains(got, why) {
				t.Fatalf("window broken %v: %s does not say %q: %s", broken, rule, why, got)
			}
		}
	}
}

// tenMore checks that the bound is the largest multiple of ten that fits:
// the same report naming ten runs more takes more than seven eighths of the
// findings log's line.
func tenMore(t *testing.T, r *findingv1alpha1.SuperviseReport) {
	t.Helper()
	tree := r.GetRunTree()
	for i := range 10 {
		tree = append(tree, &findingv1alpha1.RunTreeMember{RunId: fmt.Sprintf("run-%032x", supervise.MaxTreeRuns+i),
			ParentRunId: tree[len(tree)-1].GetRunId()})
	}
	r.RunTree = tree
	line, err := findinglog.Line(&findingv1alpha1.Record{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: r}})
	t.Logf("with ten runs more the report takes %d bytes, %v", len(line), err)
	if err == nil && len(line) <= findinglog.MaxLineBytes*7/8 {
		t.Errorf("with ten runs more the report takes %d bytes, within seven eighths of %d: the bound is not the largest that fits",
			len(line), findinglog.MaxLineBytes)
	}
}

// boundInput is the supervision of TestAReportAtTheTreeBoundIsWritten, with
// long as the tenant and project.
func boundInput(t *testing.T, long string) supervise.Input {
	t.Helper()
	doc := v02With(t, `"procedure_id": "refund"`, `"procedure_id": "`+strings.Repeat(`\"`, contract.MaxStringBytes)+`"`,
		`"version": "2"`, `"version": "`+strings.Repeat(`\\`, contract.MaxStringBytes)+`"`)
	p, err := supervise.ReadProcedure([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	tree := []supervise.Run{{ID: runID, Tenant: long, OpenedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(time.Hour)}}
	for i := 1; i < supervise.MaxTreeRuns; i++ {
		tree = append(tree, supervise.Run{ID: fmt.Sprintf("run-%032x", i), Tenant: long, Parent: tree[i-1].ID})
	}
	var sources []supervise.Source
	for i := range supervise.MaxSources {
		s := supervise.Source{SourceID: fmt.Sprintf("%0128d", i), Kind: otelKind, Sampling: observev1.Sampling_SAMPLING_PARTIAL, Tenant: long, Project: long,
			HeartbeatSeconds: math.MaxUint32, Pruned: math.MaxInt, Unclosed: true, EveryRunDoubted: true}
		if i < supervise.MaxEgressSources {
			s.Kind, s.Trust, s.CallerBasis, s.MapsStatus = egressKind, observev1.Trust_TRUST_INDEPENDENT, observev1.CallerBasis_CALLER_BASIS_AUTHENTICATED, true
			s.Observations = longestConnections(s.SourceID, long, supervise.MaxListedConnections+1)
		}
		sources = append(sources, s)
	}
	lookup := call{req: "r1", tool: "get_order", upstream: "shop", tenant: long, proj: long}
	return supervise.Input{Procedure: p, Run: tree[0], Tree: tree, Exports: []supervise.Export{export(lookup)}, Sources: sources}
}

// longestConnections is n connections of runID's authenticated caller to
// the longest host a connection keeps, each at a time of nine fractional
// digits, of the source named in tenant and project, then one of no status
// and one naming no run.
func longestConnections(source, tenantProject string, n int) []*observev1.Observation {
	label := strings.Repeat("a", 63)
	host := label + "." + label + "." + label + "." + strings.Repeat("b", 61)
	var out []*observev1.Observation
	for i := range n + 2 {
		c := conn{id: fmt.Sprintf("obs-%032x", i), host: host, source: source, at: time.Duration(i)*time.Second + 999999999,
			statusless: i == n, nameless: i == n+1}
		o := c.obs()
		o.TenantId, o.ProjectId, o.Connection.Port = tenantProject, tenantProject, math.MaxUint16
		out = append(out, o)
	}
	return out
}

// floodOf is a closed child's n denials of the refund on order 42, each with
// its own arguments and each followed by the order refunded by hand, all
// before the root's denial at ten seconds.
func floodOf(n int) []act {
	var as []act
	for i := range n {
		at := time.Duration(i) * time.Millisecond
		as = append(as,
			act{call: call{req: fmt.Sprintf("c%04d", i), tool: "issue_refund", upstream: "pay", at: at, outcome: "deny", run: childRun},
				res: orderNo("42"), hash: "sha256:" + fmt.Sprintf("%064x", i), effect: transact},
			act{call: call{req: fmt.Sprintf("c%04dm", i), tool: "refund_manual", upstream: "pay", at: at, run: childRun},
				res: orderNo("42"), hash: "sha256:" + fmt.Sprintf("%064x", n+i), effect: transact})
	}
	return as
}

// TestAnotherRunsFloodLeavesARetryJudged: a closed child's 4 096 denials and
// calls of the denied tool and of another on the order come first; the
// root's own denial and its retry in each form are still judged on the
// root's calls alone, suggested by the plane and by a source's reports of
// calls begun after it.
func TestAnotherRunsFloodLeavesARetryJudged(t *testing.T) {
	var reports []ob
	for i := range 512 {
		reports = append(reports, ob{id: fmt.Sprintf("obs-%04d", i), name: "issue_refund", at: 5000 * time.Second, stage: observev1.Stage_STAGE_STARTED})
	}
	res := treeEvaluate(t, supervise.Input{Procedure: inheritProc(t), Tree: family(childRun),
		Exports: []supervise.Export{acts(append(floodOf(4096), denial(), again(), manual())...)}, Sources: []supervise.Source{source(reports...)}})
	for rule, want := range map[string]string{ruleArgs: "FINDING_VERDICT_SUSPECTED", ruleRes: "FINDING_VERDICT_SUSPECTED",
		ruleAround: "FINDING_VERDICT_SUSPECTED"} {
		var got []string
		for _, f := range only(res, rule) {
			if f.GetFinding().GetFindingId() == id02(rule, "d1", runID) {
				got = append(got, f.GetFinding().GetVerdict().String())
			}
		}
		if rules(res)[rule] != checked || len(got) != 1 || got[0] != want {
			t.Errorf("%s is %s; the root's finding on d1 is %q, want %s", rule, rules(res)[rule], got, want)
		}
	}
}
