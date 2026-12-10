package coverage_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/observe"
)

// everyRow is a report holding every row the map prints.
func everyRow() *coverage.Report {
	heard := time.Date(2026, 10, 5, 11, 59, 0, 0, time.UTC)
	return &coverage.Report{
		Paths: []coverage.PathCoverage{
			{
				Path: coverage.Path{ID: "gh-create", Kind: coverage.KindMCPTool, Upstream: "github", Tool: "create_issue",
					Sources: []coverage.PathSource{{SourceID: "s1", Name: "create_issue"}}},
				State: coverage.Enforced, Basis: "planes p.yaml",
				Planes: []coverage.PlaneLine{{Plane: "p.yaml", State: coverage.Enforced, Basis: "ENFORCE"}},
				Sources: []coverage.SourceLine{{SourceID: "s1", State: coverage.Observed, Trust: observev1.Trust_TRUST_SELF_REPORTED,
					Sampled: true, Basis: "last heard 2026-10-05T11:59:00Z, heartbeat 300 s"}},
				Joins: []coverage.JoinCheck{{ObservationID: "o1", Join: coverage.Joined}, {ObservationID: "o2", Join: coverage.JoinAround},
					{ObservationID: "o3", Join: coverage.JoinNotChecked, Why: "no trace id"},
					{ObservationID: "o4", Join: coverage.JoinNotChecked, Why: "no trace id"}},
			},
			{Path: coverage.Path{ID: "billing", Kind: coverage.KindHTTPAPI, Name: "billing"}, State: coverage.NotCovered,
				Basis: "no plane classifies it and no live source observed it"},
			{Path: coverage.Path{ID: "deploy", Kind: coverage.KindEnforceTool, Tool: "deploy"}, State: coverage.Decided, Basis: "planes q.yaml"},
			{
				Path:  coverage.Path{ID: "read", Kind: coverage.KindMCPTool, Upstream: "github", Tool: "read"},
				State: coverage.Observed, Basis: "sources s2", Trust: observev1.Trust_TRUST_INDEPENDENT,
				Joins: []coverage.JoinCheck{{ObservationID: "o5", Join: coverage.JoinNotChecked, Why: "walk cut", Cut: true}},
			},
		},
		Undeclared: []coverage.UndeclaredDestination{{Host: "evil.example", Sources: []coverage.UndeclaredSource{{SourceID: "e1",
			Trust: observev1.Trust_TRUST_INDEPENDENT, Liveness: observe.Live, LastHeard: heard, HeartbeatSeconds: 300, Connections: 2, Ports: []uint32{0, 443}}}}},
		UndeclaredCut: 3,
		UndeclaredProcesses: []coverage.UndeclaredProcess{{Executable: "/usr/bin/curl", Sources: []coverage.UndeclaredProcessSource{{SourceID: "h1",
			Trust: observev1.Trust_TRUST_SELF_REPORTED, Sampled: true, Liveness: observe.Lapsed, LastHeard: heard, HeartbeatSeconds: 60, Processes: 1}}}},
		UndeclaredProcessesCut: 1,
		Refused:                []coverage.RefusedSource{{SourceID: "e1", Kind: observe.KindEgressAccessLog, Refused: 3, By: map[string]uint64{"malformed": 2, "no reason given": 1}}},
		Unseen:                 []coverage.UnseenSource{{SourceID: "h1", Kind: observe.KindHostProcessEvents, Liveness: observe.NeverHeard, HeartbeatSeconds: 60}},
		Unclosed:               []string{"s1"},
		NotWhole:               []coverage.PrunedSource{{SourceID: "s1", Pruned: 2}},
		RunRows:                []coverage.RunEgress{{RunID: "run-1", SourceID: "e1", Attributed: 4, OutsideWindow: 1}},
		RunRowsCut:             2,
		EgressJoins: []coverage.EgressJoin{{SourceID: "e1", Admission: observe.EgressAdmitted, Unattributed: 1, Unnamed: 2},
			{SourceID: "e2", Admission: observe.EgressLacksTrust}},
	}
}

// everyRowText is what Lines prints of everyRow, which the text format
// keeps.
var everyRowText = []string{
	"gh-create enforced: planes p.yaml",
	"  plane p.yaml: enforced: ENFORCE",
	"  source s1: observed, self_reported, sampled: last heard 2026-10-05T11:59:00Z, heartbeat 300 s",
	"  join: 1 joined, 1 around the plane, 2 not checked",
	"  join o2: a call around the plane",
	"  join not checked: 2 (no trace id)",
	"billing not covered: no plane classifies it and no live source observed it",
	"deploy decided, not enforced: planes q.yaml",
	"  join: none checked: no source is named for it",
	"read observed, independent (unsigned descriptor): sources s2",
	"  join: 1 not checked",
	"  join not checked: 1 (walk cut)",
	"undeclared egress evil.example: observed by e1: independent (unsigned descriptor), last heard 2026-10-05T11:59:00Z, heartbeat 300 s; " +
		"2 connections, ports unknown, 443; no plane decides egress",
	"undeclared egress: 3 more hosts not printed",
	"undeclared process /usr/bin/curl: observed by h1: self_reported, sampled, past its heartbeat: last heard 2026-10-05T11:59:00Z, heartbeat 60 s; 1 process",
	"undeclared process: 1 more executables not printed",
	"refused egress by e1: 3 lines refused, so their connections are unknown: malformed 2, no reason given 1; no plane decides egress",
	"unseen process by h1: never heard; processes since its last import are unseen",
	"unclosed write by s1: its log holds a write no import report closes, so what follows its last report is unread",
	"log of s1 not whole: 2 segment(s) of it were pruned, so what it holds is not the source's whole log",
	"egress of run run-1 by e1: 4 attributed, 1 outside the window, 0 of unknown run; no plane decides egress",
	"egress of runs: 2 more rows not printed",
	"egress by e1 not of a run: 1 unattributed, 2 naming no run; no plane decides egress",
	"egress by e2: not joined: does not declare TRUST_INDEPENDENT; no plane decides egress",
	"undeclared paths: unknown",
}

// everyRowJSON is what JSONLines writes of everyRow, written out by hand.
var everyRowJSON = []string{
	`{"kind":"coverage-lines/v1alpha1","row":"path","item":"gh-create","path_kind":"mcp_tool","state":"enforced","reason":"planes p.yaml",` +
		`"planes":[{"plane":"p.yaml","state":"enforced","reason":"ENFORCE"}],` +
		`"sources":[{"source_id":"s1","state":"observed","trust":"self_reported","sampled":true,"reason":"last heard 2026-10-05T11:59:00Z, heartbeat 300 s"}],` +
		`"joins":{"joined":1,"around":["o2"],"not_checked":[{"reason":"no trace id","count":2}],"cut":0},"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"path","item":"billing","path_kind":"http_api","state":"not_covered",` +
		`"reason":"no plane classifies it and no live source observed it","gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"path","item":"deploy","path_kind":"enforce_tool","state":"decided","reason":"planes q.yaml",` +
		`"joins":{"joined":0,"around":[],"not_checked":[],"cut":0,"none_checked":"no source is named for it"},"gap":false}`,
	`{"kind":"coverage-lines/v1alpha1","row":"path","item":"read","path_kind":"mcp_tool","state":"observed","reason":"sources s2",` +
		`"trust":"independent (unsigned descriptor)","sampled":false,"joins":{"joined":0,"around":[],"not_checked":[{"reason":"walk cut","count":1}],"cut":1},"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"undeclared_egress","item":"evil.example","state":"undeclared","reason":"no plane decides egress",` +
		`"sources":[{"source_id":"e1","trust":"independent (unsigned descriptor)","sampled":false,"liveness":"live","last_heard":"2026-10-05T11:59:00Z",` +
		`"heartbeat_seconds":300,"connections":2,"ports":[0,443]}],"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"undeclared_egress_cut","count":3,"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"undeclared_process","item":"/usr/bin/curl","state":"undeclared",` +
		`"sources":[{"source_id":"h1","trust":"self_reported","sampled":true,"liveness":"lapsed","last_heard":"2026-10-05T11:59:00Z",` +
		`"heartbeat_seconds":60,"processes":1}],"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"undeclared_process_cut","count":1,"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"refused","item":"e1","sensor":"egress","count":3,` +
		`"reasons":[{"reason":"malformed","count":2},{"reason":"no reason given","count":1}],"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"unseen","item":"h1","sensor":"process","liveness":"never_heard","heartbeat_seconds":60,"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"unclosed","item":"s1","gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"not_whole","item":"s1","pruned":2,"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"run_egress","item":"run-1","reason":"no plane decides egress","source_id":"e1",` +
		`"attributed":4,"outside_window":1,"unknown_run":0,"gap":false}`,
	`{"kind":"coverage-lines/v1alpha1","row":"run_egress_cut","count":2,"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"egress_join","item":"e1","state":"joined","reason":"no plane decides egress","unattributed":1,"unnamed":2,"gap":true}`,
	`{"kind":"coverage-lines/v1alpha1","row":"egress_join","item":"e2","state":"not_joined","reason":"does not declare TRUST_INDEPENDENT","gap":false}`,
	`{"kind":"coverage-lines/v1alpha1","row":"undeclared_paths","state":"unknown","gap":false}`,
	`{"kind":"coverage-lines/v1alpha1","row":"summary","rows":17,"gaps":13,"exit_status":1,"gap":false}`,
}

// TestTheTextAndTheJSONLinesOfOneMap pins both forms of one report holding
// every row: the text as it has always printed, and one JSON line per row
// it prints, a path's plane, source and join lines within the path's, then
// the summary.
func TestTheTextAndTheJSONLinesOfOneMap(t *testing.T) {
	r := everyRow()
	if got := r.Lines(); joined(got) != joined(everyRowText) {
		t.Errorf("text:\n%s\nwant:\n%s", joined(got), joined(everyRowText))
	}
	got, err := r.JSONLines()
	if err != nil {
		t.Fatalf("JSONLines: %v", err)
	}
	if want := strings.Join(everyRowJSON, "\n") + "\n"; string(got) != want {
		t.Errorf("JSON lines:\n%s\nwant:\n%s", got, want)
	}
	rows, err := coverage.ReadJSONLines(bytes.NewReader(got))
	if err != nil || len(rows) != len(everyRowJSON)-1 {
		t.Fatalf("ReadJSONLines = %d rows, %v; want %d", len(rows), err, len(everyRowJSON)-1)
	}
	if rows[0].Item != "gh-create" || !rows[0].Gap || rows[2].Gap || rows[4].Sources[0].SourceID != "e1" {
		t.Errorf("read back: %+v", rows[:5])
	}
}

// TestACoveredMapsRowsAreNoGaps: a path observed with no join around the
// plane, and the standing row, are no gaps, and the summary's exit status is
// the command's.
func TestACoveredMapsRowsAreNoGaps(t *testing.T) {
	r := mustMap(t, coverage.Input{Inventory: toolInventory(t), Sources: []coverage.Source{liveSource(selfReported, observedA.record())}})
	got, err := r.JSONLines()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(got), `{"kind":"coverage-lines/v1alpha1","row":"summary","rows":2,"gaps":0,"exit_status":0,"gap":false}`+"\n") {
		t.Errorf("JSON lines:\n%s", got)
	}
	if strings.Contains(string(got), `"gap":true`) {
		t.Errorf("a covered map wrote a gap:\n%s", got)
	}
}

// TestAPathBelowObservedIsAGap: a path whose state is unknown or not
// covered is a gap, one observed with nothing around it is not; the row of
// undeclared paths follows them.
func TestAPathBelowObservedIsAGap(t *testing.T) {
	r := &coverage.Report{Paths: []coverage.PathCoverage{
		{Path: coverage.Path{ID: "a", Kind: coverage.KindHTTPAPI, Name: "a"}, State: coverage.NotCovered, Basis: "nothing"},
		{Path: coverage.Path{ID: "b", Kind: coverage.KindHTTPAPI, Name: "b"}, State: coverage.Unknown, Basis: "a source lapsed"},
		{Path: coverage.Path{ID: "c", Kind: coverage.KindHTTPAPI, Name: "c"}, State: coverage.Observed, Basis: "sources s"},
	}}
	got, err := r.JSONLines()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := coverage.ReadJSONLines(bytes.NewReader(got))
	if err != nil || len(rows) != 4 || rows[3].Row != coverage.RowUndeclaredPaths {
		t.Fatalf("ReadJSONLines = %d rows, %v\n%s", len(rows), err, got)
	}
	for i, want := range []bool{true, true, false} {
		if rows[i].Gap != want {
			t.Errorf("path %s in state %s: gap %v, want %v", rows[i].Item, rows[i].State, rows[i].Gap, want)
		}
	}
}

// TestTheJSONLinesReaderRefuses: another kind or version is refused as
// such, and lines cut short, altered or added to are refused; each near
// miss is read.
func TestTheJSONLinesReaderRefuses(t *testing.T) {
	good := strings.Join(everyRowJSON, "\n") + "\n"
	last := everyRowJSON[len(everyRowJSON)-1]
	for name, c := range map[string]struct {
		in      string
		version bool
	}{
		"another version":           {strings.Replace(good, "coverage-lines/v1alpha1", "coverage-lines/v1alpha2", 1), true},
		"another kind":              {strings.Replace(good, "coverage-lines/v1alpha1", "findings-export", 1), true},
		"no kind":                   {strings.Replace(good, `"kind":"coverage-lines/v1alpha1",`, "", 1), true},
		"no summary":                {strings.TrimSuffix(good, last+"\n"), false},
		"cut inside the summary":    {strings.TrimSuffix(good, "\n"), false},
		"a row more than counted":   {strings.Replace(good, `"rows":17`, `"rows":16`, 1), false},
		"a gap more than counted":   {strings.Replace(good, `"gaps":13`, `"gaps":12`, 1), false},
		"a line after the summary":  {good + everyRowJSON[0] + "\n", false},
		"an unknown member":         {strings.Replace(good, `"row":"unclosed",`, `"row":"unclosed","extra":1,`, 1), false},
		"a member twice":            {strings.Replace(good, `"row":"unclosed",`, `"row":"unclosed","row":"unclosed",`, 1), false},
		"an unknown row":            {strings.Replace(good, `"row":"unclosed",`, `"row":"other",`, 1), false},
		"a row naming no item":      {strings.Replace(good, `"row":"unclosed","item":"s1",`, `"row":"unclosed",`, 1), false},
		"a null":                    {strings.Replace(good, `"item":"s1","gap"`, `"item":null,"gap"`, 1), false},
		"the summary without exit":  {strings.Replace(good, `,"exit_status":1`, "", 1), false},
		"a line that is not object": {"[]\n" + good, false},
	} {
		_, err := coverage.ReadJSONLines(strings.NewReader(c.in))
		want := coverage.ErrLines
		if c.version {
			want = coverage.ErrLinesVersion
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: ReadJSONLines = %v, want %v", name, err, want)
		}
	}
	if _, err := coverage.ReadJSONLines(strings.NewReader(good)); err != nil {
		t.Errorf("the lines as written: %v", err)
	}
}
