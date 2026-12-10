package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/reaction/stoplist"
)

const incidentPreset = "../../testdata/incident/example-preset.json"

// incidentTree is a stop tree whose findings log holds three findings of
// one rule: f1 and f2 of the open run, which react stopped and covered,
// and f3 of the second run, written after react ran. f1 is reviewed, a
// coverage map's lines are written beside it.
type incidentTree struct {
	stopTree
	log, reviews, coverage string
}

func newIncidentTree(t *testing.T) incidentTree {
	t.Helper()
	tr := incidentTree{stopTree: newStopTree(t)}
	tr.log = tr.findingsDir(t, "log", finding(1, tr.open, denial, confirmed), finding(2, tr.open, denial, confirmed))
	if code, stdout, stderr := tr.react(t, tr.log, time.Now()); code != exitOK || !strings.Contains(stdout, "stops 1, covered 1") {
		t.Fatalf("react: exit %d, %q %q", code, stdout, stderr)
	}
	appendLog(t, tr.log, finding(3, tr.second, denial, confirmed))
	tr.reviews = filepath.Join(tr.dir, "reviews")
	if code, _, stderr := invoke(t, "findings", "review", "--reviews", tr.reviews, "--findings", tr.log, "--finding", fid(1),
		"--state", "closed", "--disposition", "false_positive", "--note", "seen", "--base", "0", "--author", "alice"); code != exitOK {
		t.Fatalf("findings review: exit %d, %q", code, stderr)
	}
	cov := newCoverageTree(t, `, {"id":"egress.api","kind":"egress","host":"api.example"}`)
	cov.importFresh(t)
	_, lines, _ := invoke(t, cov.args("--format", "jsonl")...)
	tr.coverage = filepath.Join(tr.dir, "coverage.jsonl")
	writeFixture(t, tr.coverage, lines)
	return tr
}

func (tr incidentTree) export(t *testing.T, scope ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"incident", "export", "--tenant", "acme", "--project", "orders"}, scope...)
	return invoke(t, append(args, "--findings", tr.log, "--reviews", tr.reviews, "--stops", tr.stops, "--coverage", tr.coverage,
		"--preset", incidentPreset)...)
}

// wantRecordsOfF1 holds p to f1's records: the finding, its review, the
// stop react wrote, the one coverage gap and no checkpoint.
func (tr incidentTree) wantRecordsOfF1(t *testing.T, p *incident.Package) {
	t.Helper()
	if len(p.Findings) != 1 || p.Findings[0].FindingID != fid(1) || p.Findings[0].From != "findings-1" {
		t.Errorf("findings %+v", p.Findings)
	}
	if len(p.Reviews) != 1 || p.Reviews[0].Disposition != "false_positive" || p.Reviews[0].Authority != "claim" || p.Reviews[0].Note != "seen" {
		t.Errorf("reviews %+v", p.Reviews)
	}
	tr.wantStopOfF1(t, p)
	if len(p.CoverageGaps) != 1 || p.CoverageGaps[0].Item != "egress.api" || len(p.Checkpoints) != 0 {
		t.Errorf("coverage gaps %+v, checkpoints %+v from a binary that reads none", p.CoverageGaps, p.Checkpoints)
	}
}

func (tr incidentTree) wantStopOfF1(t *testing.T, p *incident.Package) {
	t.Helper()
	if len(p.Stops) != 1 || p.Stops[0].FindingID != fid(1) || p.Stops[0].Line != 2 || p.Stops[0].RunID != tr.open || len(p.Covered) != 0 {
		t.Errorf("stops %+v, covered %+v", p.Stops, p.Covered)
	}
}

// read is the package of scope, read back.
func (tr incidentTree) read(t *testing.T, scope ...string) *incident.Package {
	t.Helper()
	code, stdout, stderr := tr.export(t, scope...)
	return readIncident(t, code, stdout, stderr)
}

func readIncident(t *testing.T, code int, stdout, stderr string) *incident.Package {
	t.Helper()
	if code != exitOK {
		t.Fatalf("incident export: exit %d, stderr %q", code, stderr)
	}
	p, err := incident.Read([]byte(stdout))
	if err != nil {
		t.Fatalf("incident.Read: %v\n%s", err, stdout)
	}
	want := brand.CLI + ": incident export: package digest " + incident.Digest([]byte(stdout)) + "; "
	if !strings.HasPrefix(stderr, want) || !strings.Contains(stderr, "no tamper evidence") || strings.Count(stderr, "\n") != 1 {
		t.Errorf("stderr %q, want one line starting %q and saying the digest is no tamper evidence", stderr, want)
	}
	return p
}

// incidentInput is the input record of id, or one stating "absent".
func incidentInput(p *incident.Package, id string) incident.InputRecord {
	for _, in := range p.Inputs {
		if in.ID == id {
			return in
		}
	}
	return incident.InputRecord{ID: id, State: "absent"}
}

func incidentState(p *incident.Package, id string) string { return incidentInput(p, id).State }

func wantStates(t *testing.T, p *incident.Package, want map[string]string) {
	t.Helper()
	for id, state := range want {
		if got := incidentState(p, id); got != state {
			t.Errorf("input %s is %s, want %s", id, got, state)
		}
	}
}

// TestIncidentExportOfAReactedFinding: the package of a reviewed finding
// react stopped holds the finding, its review, its stop, the coverage gaps
// and no checkpoint, states each input it read complete, the trail not
// given, the checkpoints, the reactions and the deliveries missing with
// why, and maps the preset's requirements to them.
func TestIncidentExportOfAReactedFinding(t *testing.T) {
	tr := newIncidentTree(t)
	p := tr.read(t, "--finding", fid(1))
	tr.wantRecordsOfF1(t, p)
	wantStates(t, p, map[string]string{"findings-1": "complete", "reviews": "complete", "stops": "complete", "coverage": "complete",
		"checkpoints": "missing", "trail": "missing", "reaction_attempts": "missing", "notification_delivery": "missing"})
	if got := incidentInput(p, "checkpoints"); got.Why != checkpointsUnread {
		t.Errorf("checkpoints missing for %q, want %q", got.Why, checkpointsUnread)
	}
	if p.Header.PresetID != "example-incident-review" || len(p.Requirements) != 6 {
		t.Errorf("preset %q, %d requirements", p.Header.PresetID, len(p.Requirements))
	}
}

// TestIncidentExportNeverShowsAReactionThatWroteNoStop: a finding react
// covered under another's stop has a covered record and no stop; one react
// never saw has neither; both state the reaction attempts missing; the run
// holds the stop and the covered line.
func TestIncidentExportNeverShowsAReactionThatWroteNoStop(t *testing.T) {
	tr := newIncidentTree(t)
	coveredOne := tr.read(t, "--finding", fid(2))
	if len(coveredOne.Stops) != 0 || len(coveredOne.Covered) != 1 || coveredOne.Covered[0].FindingID != fid(2) {
		t.Errorf("f2: stops %+v, covered %+v", coveredOne.Stops, coveredOne.Covered)
	}
	unseen := tr.read(t, "--finding", fid(3))
	if len(unseen.Stops) != 0 || len(unseen.Covered) != 0 || len(unseen.Lifts) != 0 {
		t.Errorf("f3: stops %+v, covered %+v, lifts %+v", unseen.Stops, unseen.Covered, unseen.Lifts)
	}
	for _, p := range []*incident.Package{coveredOne, unseen} {
		if incidentState(p, "reaction_attempts") != "missing" {
			t.Errorf("reaction attempts %s", incidentState(p, "reaction_attempts"))
		}
	}
	run := tr.read(t, "--run", tr.open)
	if len(run.Findings) != 2 || len(run.Stops) != 1 || len(run.Covered) != 1 {
		t.Errorf("run: findings %d, stops %+v, covered %+v", len(run.Findings), run.Stops, run.Covered)
	}
}

// TestIncidentExportStatesWhatItCouldNotRead: a stop list torn mid-line is
// gapped, naming its tail, and inputs named that do not exist are missing.
func TestIncidentExportStatesWhatItCouldNotRead(t *testing.T) {
	tr := newIncidentTree(t)
	f, err := os.OpenFile(filepath.Join(tr.stops, stoplist.FileName), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"kind":"stop","line":`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	nowhere := filepath.Join(tr.dir, "nowhere")
	code, stdout, stderr := invoke(t, "incident", "export", "--tenant", "acme", "--project", "orders", "--finding", fid(1),
		"--findings", tr.log, "--stops", tr.stops, "--reviews", nowhere, "--evidence", nowhere, "--coverage", nowhere)
	p := readIncident(t, code, stdout, stderr)
	wantStates(t, p, map[string]string{"stops": "gapped", "reviews": "missing", "trail": "missing", "coverage": "missing", "checkpoints": "missing"})
	if gaps := incidentInput(p, "stops").Gaps; !slices.ContainsFunc(gaps, func(g string) bool { return strings.Contains(g, "after the last newline") }) {
		t.Errorf("stops gaps %q", gaps)
	}
	if len(p.Stops) != 1 {
		t.Errorf("the whole lines before the tear: stops %+v", p.Stops)
	}
}

// TestIncidentExportRefuses: a usage error, the checkpoints flag among
// them, exits 2; a finding the logs do not hold, a findings log of another
// tenant and a preset that asks for a verdict exit 1; none writes a byte of
// a package. Four findings logs are taken where five are refused.
func TestIncidentExportRefuses(t *testing.T) {
	tr := newIncidentTree(t)
	base := []string{"incident", "export", "--tenant", "acme", "--project", "orders"}
	for name, args := range map[string][]string{
		"no target":   append(slices.Clone(base), "--findings", tr.log),
		"two targets": append(slices.Clone(base), "--finding", fid(1), "--run", tr.open),
		"no tenant":   {"incident", "export", "--project", "orders", "--finding", fid(1)},
		"an argument": append(slices.Clone(base), "--finding", fid(1), "extra"),
		"five logs":   append(slices.Clone(base), "--finding", fid(1), "--findings", tr.log, "--findings", tr.log, "--findings", tr.log, "--findings", tr.log, "--findings", tr.log),
		"checkpoints": append(slices.Clone(base), "--finding", fid(1), "--checkpoints", tr.dir),
	} {
		if code, stdout, stderr := invoke(t, args...); code != exitUsage || stdout != "" || stderr == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
	four := tr.read(t, "--finding", fid(3), "--findings", tr.log, "--findings", tr.log, "--findings", tr.log)
	if incidentState(four, "findings-4") != "complete" {
		t.Errorf("four findings logs: the fourth is %s", incidentState(four, "findings-4"))
	}
	alien := tr.findingsDir(t, "alien", alienFinding(9, tr.alien))
	verdict := filepath.Join(tr.dir, "verdict.json")
	writeFixture(t, verdict, `{"kind":"incident-preset/v1alpha1","preset_id":"p","requirements":[`+
		`{"requirement_id":"r","title":"T","records":["finding"],"pass":true}]}`)
	for name, c := range map[string]struct {
		args []string
		says string
	}{
		"an absent finding":           {[]string{"--finding", fid(7), "--findings", tr.log}, "hold no finding"},
		"findings of another project": {[]string{"--finding", fid(1), "--findings", tr.log, "--findings", alien}, "another tenant or project"},
		"a preset asking for a pass":  {[]string{"--finding", fid(1), "--findings", tr.log, "--preset", verdict}, "never a verdict"},
	} {
		code, stdout, stderr := invoke(t, append(slices.Clone(base), c.args...)...)
		if code != exitFail || stdout != "" || !strings.Contains(stderr, c.says) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want 1, nothing and %q", name, code, stdout, stderr, c.says)
		}
	}
}

// alienFinding is finding n of run under another tenant.
func alienFinding(n int, run string) *findingv1alpha1.FindingRecord {
	f := finding(n, run, denial, confirmed)
	f.TenantId = otherTenant.TenantID
	return f
}
