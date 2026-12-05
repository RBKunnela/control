package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/findinglog"
)

// egressDescriptor writes an authenticating egress source for the run's
// tenant and project under id, with basis and trust as given, and an empty
// log directory, and returns both paths. Each pair of edits replaces text
// the descriptor must hold.
func (tr supTree) egressDescriptor(t *testing.T, id, basis, trust string, edits ...string) (string, string) {
	t.Helper()
	raw, err := os.ReadFile(envoyDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(edits); i += 2 {
		if !strings.Contains(string(raw), edits[i]) {
			t.Fatalf("the descriptor holds no %q", edits[i])
		}
	}
	body := strings.NewReplacer(append([]string{`"egress-envoy"`, strconv.Quote(id), `"tenant-a"`, strconv.Quote(who.TenantID),
		`"project-a"`, strconv.Quote(supProject), `"CALLER_BASIS_ADDRESS"`, strconv.Quote(basis),
		`"TRUST_INDEPENDENT"`, strconv.Quote(trust), `"downstream_remote_address"`, `"user"`}, edits...)...).Replace(string(raw))
	descriptor, log := filepath.Join(tr.dir, id+".json"), filepath.Join(tr.dir, id+"-log")
	writeFixture(t, descriptor, body)
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	return descriptor, log
}

// egressLine is one proxy line of a connection to host at at, by user.
func egressLine(host, user string, at time.Time) string {
	return fmt.Sprintf(`{"start_time":%q,"authority":"%s:443","upstream_remote_port":443,"method":"CONNECT",`+
		`"response_code":200,"bytes_sent":1,"bytes_received":1,"user":%q}`, at.UTC().Format(time.RFC3339Nano), host, user)
}

// reportEgress is the egress the last report of the findings log in dir
// names, spelled out as attributed, outside, unknown and unnamed, with the
// report's schema first.
func reportEgress(t *testing.T, dir string) string {
	t.Helper()
	read, err := findinglog.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := "no report"
	for _, r := range read.Records {
		rep := r.GetSuperviseReport()
		if rep == nil {
			continue
		}
		out = rep.GetSchemaVersion()
		for _, e := range rep.GetEgress() {
			out += fmt.Sprintf(" %s:%d/%d/%d/%d", e.GetSourceId(), e.GetAttributed(), e.GetOutsideWindow(), e.GetUnknownRun(), e.GetUnnamed())
			for _, c := range e.GetConnections() {
				out += " " + c.GetHost()
			}
		}
	}
	return out
}

// TestSuperviseListsTheRunsConnectionsAnAuthenticatingProxySaw: the run's
// own connection within its window is listed in the report; one before the
// run opened, by the run's record, is counted outside it, and one by another
// run on record is not the run's. Once the run is closed, a connection timed
// after the close is outside its window too.
func TestSuperviseListsTheRunsConnectionsAnAuthenticatingProxySaw(t *testing.T) {
	tr := newSupTree(t)
	openedBy := time.Now()
	descriptor, log := tr.egressDescriptor(t, "egress-proxy", "CALLER_BASIS_AUTHENTICATED", "TRUST_INDEPENDENT")
	other := openRun(t, tr.runs, who, "1h").runID
	input := filepath.Join(tr.dir, "proxy.jsonl")
	writeFixture(t, input, strings.Join([]string{
		egressLine("api.example.com", tr.run, openedBy.Add(30*time.Minute)),
		egressLine("early.example.com", tr.run, openedBy.Add(-time.Hour)),
		egressLine("other.example.com", other, openedBy.Add(30*time.Minute)),
	}, "\n")+"\n")
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", descriptor, "--log", log, input); code != exitOK {
		t.Fatalf("import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	code, stdout, stderr := invoke(t, tr.args("--evidence", x, "--source", descriptor, "--log", log)...)
	if code == exitUsage || stderr != "" {
		t.Fatalf("supervise: exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	if got, want := reportEgress(t, tr.findings), "0.3 egress-proxy:1/1/0/0 api.example.com"; got != want {
		t.Errorf("open run: report %q, want %q", got, want)
	}
	tr.closeRun(t, tr.run)
	tr.findings = filepath.Join(tr.dir, "findings-closed")
	if err := os.Mkdir(tr.findings, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := invoke(t, tr.args("--evidence", x, "--source", descriptor, "--log", log)...); code == exitUsage || stderr != "" {
		t.Fatalf("supervise: exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	if got, want := reportEgress(t, tr.findings), "0.3 egress-proxy:0/2/0/0"; got != want {
		t.Errorf("closed run: report %q, want %q", got, want)
	}
}

// TestSuperviseRefusesAnEgressSourceItCannotJoin: an egress source that
// does not authenticate its callers, or that the agent could write, is
// refused, exit 2, naming what it lacks; four authenticating sources are
// read and a fifth is refused.
func TestSuperviseRefusesAnEgressSourceItCannotJoin(t *testing.T) {
	tr := newSupTree(t)
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	addr, addrLog := tr.egressDescriptor(t, "by-address", "CALLER_BASIS_ADDRESS", "TRUST_INDEPENDENT")
	supRefused(t, tr.args("--evidence", x, "--source", addr, "--log", addrLog),
		`source "by-address" is of kind "egress-access-log" and does not declare CALLER_BASIS_AUTHENTICATED`)
	self, selfLog := tr.egressDescriptor(t, "self-reported", "CALLER_BASIS_AUTHENTICATED", "TRUST_SELF_REPORTED")
	supRefused(t, tr.args("--evidence", x, "--source", self, "--log", selfLog),
		`source "self-reported" is of kind "egress-access-log" and does not declare TRUST_INDEPENDENT`)
	args := []string{"--evidence", x}
	for i := range 5 {
		d, l := tr.egressDescriptor(t, fmt.Sprintf("proxy-%d", i), "CALLER_BASIS_AUTHENTICATED", "TRUST_INDEPENDENT")
		args = append(args, "--source", d, "--log", l)
		if i < 4 {
			if code, stdout, stderr := invoke(t, tr.args(args...)...); code == exitUsage {
				t.Fatalf("%d egress sources: exit %d, stdout %q, stderr %q", i+1, code, stdout, stderr)
			}
		}
	}
	supRefused(t, tr.args(args...), "5 egress sources are given, bound 4")
}

// importEgress imports lines into the log of the egress source descriptor
// names.
func importEgress(t *testing.T, tr supTree, descriptor, log string, lines ...string) {
	t.Helper()
	input := filepath.Join(tr.dir, filepath.Base(log)+".jsonl")
	writeFixture(t, input, strings.Join(lines, "\n")+"\n")
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", descriptor, "--log", log, input); code != exitOK {
		t.Fatalf("import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// TestSuperviseRecordsAndPrintsWhatAProxyAloneSaw: with no event of the run
// read, a connection of the run within its window or outside it, one of
// the run whose status the proxy did not log, or one naming no run on record
// within the window, is still recorded in the report and printed, each
// connection listed; with only another run's connection seen, one whose
// record the runs directory holds, nothing is written.
func TestSuperviseRecordsAndPrintsWhatAProxyAloneSaw(t *testing.T) {
	tr := newSupTree(t)
	when := time.Now().Add(30 * time.Minute).UTC().Truncate(time.Millisecond)
	other := openRun(t, tr.runs, who, "1h").runID
	x := tr.export(t, other, supBase, conformingCalls()...)
	for i, c := range []struct{ line, report, counts string }{
		{egressLine("api.example.com", tr.run, when), "0.3 proxy-0:1/0/0/0 api.example.com", "1 attributed, 0 outside the window, 0 of unknown run, 0 naming no run"},
		{egressLine("api.example.com", tr.run, when.Add(-2*time.Hour)), "0.3 proxy-1:0/1/0/0", "0 attributed, 1 outside the window, 0 of unknown run, 0 naming no run"},
		{strings.Replace(egressLine("api.example.com", tr.run, when), `"response_code":200,`, "", 1), "0.3 proxy-2:0/0/1/0", "0 attributed, 0 outside the window, 1 of unknown run, 0 naming no run"},
		{egressLine("api.example.com", "-", when), "0.3 proxy-3:0/0/0/1", "0 attributed, 0 outside the window, 0 of unknown run, 1 naming no run"},
		{egressLine("api.example.com", "run-ffffffffffffffffffffffffffffffff", when), "0.3 proxy-4:0/0/0/1", "0 attributed, 0 outside the window, 0 of unknown run, 1 naming no run"},
		{egressLine("api.example.com", other, when), "no report", "0 attributed, 0 outside the window, 0 of unknown run, 0 naming no run"},
	} {
		id := fmt.Sprintf("proxy-%d", i)
		descriptor, log := tr.egressDescriptor(t, id, "CALLER_BASIS_AUTHENTICATED", "TRUST_INDEPENDENT")
		importEgress(t, tr, descriptor, log, c.line)
		tr.findings = filepath.Join(tr.dir, "findings-"+id)
		if err := os.Mkdir(tr.findings, 0o700); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := invoke(t, tr.args("--evidence", x, "--source", descriptor, "--log", log)...)
		if code != exitFail || stderr != "" {
			t.Fatalf("%s: supervise: exit %d, stderr %q, stdout\n%s", id, code, stderr, stdout)
		}
		wants := []string{"\negress " + id + ": " + c.counts + "\n", "\nfindings log: 0 written, 0 already held\n"}
		if c.report == "no report" {
			wants[1] = "\nfindings log: nothing written, no event of the run was read\n"
			if entries, err := os.ReadDir(tr.findings); err != nil || len(entries) != 0 {
				t.Errorf("%s: a run nothing saw left the findings directory with %v, %v", id, entries, err)
			}
		} else if got := reportEgress(t, tr.findings); got != c.report {
			t.Errorf("%s: report %q, want %q", id, got, c.report)
		}
		if i == 0 {
			wants = append(wants, "\negress proxy-0: api.example.com:443 at "+when.Format(time.RFC3339Nano)+" obs-")
		}
		for _, want := range wants {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: stdout does not hold %q:\n%s", id, want, stdout)
			}
		}
	}
}

// TestSuperviseRefusesAnEgressSourceThatMapsNoStatus: without the proxy's
// status a refused authentication reads as an admitted one, so the source
// is refused, exit 2.
func TestSuperviseRefusesAnEgressSourceThatMapsNoStatus(t *testing.T) {
	tr := newSupTree(t)
	descriptor, log := tr.egressDescriptor(t, "no-status", "CALLER_BASIS_AUTHENTICATED", "TRUST_INDEPENDENT", `"status": "response_code",`, "")
	x := tr.export(t, tr.run, supBase, conformingCalls()...)
	supRefused(t, tr.args("--evidence", x, "--source", descriptor, "--log", log),
		`source "no-status" is of kind "egress-access-log" and maps no status, so a refused authentication cannot be told from an admitted one; supervise reads none`)
}
