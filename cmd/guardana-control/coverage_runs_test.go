package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/runs"
)

const runsInventory = `{"schema_version":"0.1","paths":[{"id":"out","kind":"egress","host":"api.example.com",` +
	`"sources":[{"source_id":"proxy","name":"api.example.com"}]}]}`

// runsCoverage is an unsigned runs directory, an inventory of one egress path
// seen by source proxy, and proxy's descriptor, an authenticating source of
// tenant acme and project orders whose heartbeat of a day keeps it live
// through connections hours old.
type runsCoverage struct{ dir, runs, inventory, descriptor string }

func newRunsCoverage(t *testing.T) runsCoverage {
	t.Helper()
	c := runsCoverage{dir: t.TempDir()}
	c.runs, c.inventory = filepath.Join(c.dir, "runs"), filepath.Join(c.dir, "inventory.json")
	if err := os.Mkdir(c.runs, 0o700); err != nil {
		t.Fatal(err)
	}
	a, err := runs.InitAdmin(context.Background(), c.runs)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, c.inventory, runsInventory)
	c.descriptor, _ = supTree{dir: c.dir}.egressDescriptor(t, "proxy", "CALLER_BASIS_AUTHENTICATED", "TRUST_INDEPENDENT",
		`"heartbeat_seconds": 300`, `"heartbeat_seconds": 86400`)
	return c
}

// runAt opens a run of w in dir at opened, for ttl, and returns its id.
func runAt(t *testing.T, dir string, w runs.Identity, opened time.Time, ttl time.Duration) string {
	t.Helper()
	a, err := runs.InitAdmin(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	rec, _, err := a.Open(context.Background(), runs.OpenRequest{Who: w, TTL: ttl, Now: opened})
	if err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

// logOf imports lines into a new log of descriptor under name, and returns
// the log directory.
func (c runsCoverage) logOf(t *testing.T, descriptor, name string, lines ...string) string {
	t.Helper()
	log := filepath.Join(c.dir, name)
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	importEgress(t, supTree{dir: c.dir}, descriptor, log, lines...)
	return log
}

// rows runs coverage over the logs, each with proxy's descriptor, and
// returns the exit status, the rows between the path's two lines and the
// standing row, and standard error.
func (c runsCoverage) rows(t *testing.T, extra []string, logs ...string) (int, []string, string) {
	t.Helper()
	args := []string{"coverage", "--inventory", c.inventory}
	for _, l := range logs {
		args = append(args, "--source", c.descriptor, "--log", l)
	}
	code, stdout, stderr := invoke(t, append(args, extra...)...)
	lines := outputLines(stdout)
	if code == exitUsage || len(lines) < 3 || lines[len(lines)-1] != "undeclared paths: unknown" {
		t.Fatalf("coverage: exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	return code, lines[2 : len(lines)-1], stderr
}

// closeRun closes the run id in dir at the time at.
func closeRun(t *testing.T, dir, id string, at time.Time) {
	t.Helper()
	a, err := runs.InitAdmin(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(a.CloseRun(context.Background(), id, at), a.Close()); err != nil {
		t.Fatal(err)
	}
}

func cliRunRow(run string, attributed, outside, unknown int) string {
	return fmt.Sprintf("egress of run %s by proxy: %d attributed, %d outside the window, %d of unknown run; no plane decides egress",
		run, attributed, outside, unknown)
}

func cliNoRunRow(unattributed, unnamed int) string {
	return fmt.Sprintf("egress by proxy not of a run: %d unattributed, %d naming no run; no plane decides egress", unattributed, unnamed)
}

// TestCoverageJoinsEachConnectionToTheRunItsCallerNames: with --runs, a run
// with connections within its window and outside it, or after its close,
// leaves coverage at 0; a caller with no record, an unreadable record, a
// pruned record or a connection with no status is of unknown run, an
// unreadable record named on standard error, and a caller naming no run is
// unnamed, each exit 1; a 407 and a run of another tenant are unattributed,
// exit 0. Without --runs, nothing is joined and nothing changes.
func TestCoverageJoinsEachConnectionToTheRunItsCallerNames(t *testing.T) {
	c := newRunsCoverage(t)
	now := time.Now()
	run := runAt(t, c.runs, who, now.Add(-time.Hour), 2*time.Hour)
	other := who
	other.TenantID = "other"
	ofOther := runAt(t, c.runs, other, now.Add(-time.Hour), 2*time.Hour)
	unreadable := runAt(t, c.runs, who, now.Add(-time.Hour), 2*time.Hour)
	pruned := runAt(t, c.runs, who, now.Add(-3*time.Hour), time.Hour)
	closed := runAt(t, c.runs, who, now.Add(-time.Hour), 2*time.Hour)
	cutoff := now.Add(-90 * time.Minute).UTC().Format(time.RFC3339)
	if code, stdout, stderr := invoke(t, "runs", "prune", "--expired-before", cutoff, "--archive", filepath.Join(c.dir, "archive"), c.runs); code != exitOK {
		t.Fatalf("prune: exit %d, %q, %q", code, stdout, stderr)
	}
	closeRun(t, c.runs, closed, now.Add(-30*time.Minute))
	writeFixture(t, filepath.Join(c.runs, unreadable+".run.json"), "{")
	const absent = "run-ffffffffffffffffffffffffffffffff"
	inside := now.Add(-30 * time.Minute)
	noStatus := strings.Replace(egressLine("api.example.com", run, inside), `"response_code":200,`, "", 1)
	for i, k := range []struct {
		name  string
		lines []string
		want  []string
		exit  int
		note  string
	}{
		{"within and outside the window", []string{egressLine("api.example.com", run, inside), egressLine("api.example.com", run, now.Add(-2*time.Hour))},
			[]string{cliRunRow(run, 1, 1, 0), cliNoRunRow(0, 0)}, exitOK, ""},
		{"after the run's close", []string{egressLine("api.example.com", closed, now.Add(-10*time.Minute))},
			[]string{cliRunRow(closed, 0, 1, 0), cliNoRunRow(0, 0)}, exitOK, ""},
		{"no record", []string{egressLine("api.example.com", absent, inside)}, []string{cliRunRow(absent, 0, 0, 1), cliNoRunRow(0, 0)}, exitFail, ""},
		{"an unreadable record", []string{egressLine("api.example.com", unreadable, inside)},
			[]string{cliRunRow(unreadable, 0, 0, 1), cliNoRunRow(0, 0)}, exitFail,
			brand.CLI + ": coverage: run " + unreadable + ": its record was not read: "},
		{"a pruned record", []string{egressLine("api.example.com", pruned, now.Add(-150*time.Minute))},
			[]string{cliRunRow(pruned, 0, 0, 1), cliNoRunRow(0, 0)}, exitFail, ""},
		{"no status", []string{noStatus}, []string{cliRunRow(run, 0, 0, 1), cliNoRunRow(0, 0)}, exitFail, ""},
		{"a 407", []string{strings.Replace(egressLine("api.example.com", run, inside), `"response_code":200`, `"response_code":407`, 1)},
			[]string{cliNoRunRow(1, 0)}, exitOK, ""},
		{"another tenant", []string{egressLine("api.example.com", ofOther, inside)}, []string{cliNoRunRow(1, 0)}, exitOK, ""},
		{"no run named", []string{egressLine("api.example.com", "-", inside)}, []string{cliNoRunRow(0, 1)}, exitFail, ""},
	} {
		log := c.logOf(t, c.descriptor, fmt.Sprintf("log-%d", i), k.lines...)
		code, rows, stderr := c.rows(t, []string{"--runs", c.runs}, log)
		noted := stderr == "" && k.note == "" || k.note != "" && strings.HasPrefix(stderr, k.note) && strings.Count(stderr, "\n") == 1
		if code != k.exit || !noted || strings.Join(rows, "\n") != strings.Join(k.want, "\n") {
			t.Errorf("%s: exit %d, stderr %q, rows:\n%s\nwant exit %d and:\n%s", k.name, code, stderr, strings.Join(rows, "\n"), k.exit, strings.Join(k.want, "\n"))
		}
		if code, rows, _ := c.rows(t, nil, log); code != exitOK || len(rows) != 0 {
			t.Errorf("%s without --runs: exit %d, rows %q; want 0 and none", k.name, code, rows)
		}
	}
}

// TestCoverageSaysAnEgressSourceItDoesNotJoin: a source that does not
// authenticate its callers or that maps no status is not joined, says so in
// one row of its own, and leaves the status as it was, though its connection
// names a run no record holds.
func TestCoverageSaysAnEgressSourceItDoesNotJoin(t *testing.T) {
	c := newRunsCoverage(t)
	line := egressLine("api.example.com", "run-ffffffffffffffffffffffffffffffff", time.Now().Add(-time.Minute))
	tr := supTree{dir: c.dir}
	addr, addrLog := tr.egressDescriptor(t, "by-address", "CALLER_BASIS_ADDRESS", "TRUST_INDEPENDENT")
	importEgress(t, tr, addr, addrLog, line)
	unmapped, unmappedLog := tr.egressDescriptor(t, "unmapped", "CALLER_BASIS_AUTHENTICATED", "TRUST_INDEPENDENT", `"status": "response_code",`, "")
	importEgress(t, tr, unmapped, unmappedLog, line)
	log := c.logOf(t, c.descriptor, "log", egressLine("api.example.com", "-", time.Now().Add(-time.Minute)))
	code, rows, _ := c.rows(t, []string{"--source", addr, "--log", addrLog, "--source", unmapped, "--log", unmappedLog, "--runs", c.runs}, log)
	want := []string{cliNoRunRow(0, 1),
		"egress by by-address: not joined: does not declare CALLER_BASIS_AUTHENTICATED; no plane decides egress",
		"egress by unmapped: not joined: maps no status, so a refused authentication cannot be told from an admitted one; no plane decides egress"}
	if code != exitFail || strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("exit %d, rows:\n%s\nwant 1 and:\n%s", code, strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	log = c.logOf(t, c.descriptor, "log-named", egressLine("api.example.com", runAt(t, c.runs, who, time.Now().Add(-time.Hour), 2*time.Hour), time.Now().Add(-time.Minute)))
	if code, rows, _ := c.rows(t, []string{"--source", addr, "--log", addrLog, "--source", unmapped, "--log", unmappedLog, "--runs", c.runs}, log); code != exitOK || len(rows) != 4 {
		t.Errorf("with only an attributed connection joined: exit %d, rows:\n%s\nwant 0 and four rows", code, strings.Join(rows, "\n"))
	}
}

// TestCoverageLooksUpNoMoreThan256Callers: of 257 callers no record holds,
// the first 256 are looked up and each of unknown run; the last is not looked
// up and names no run. With 256, none names no run, and a caller whose line
// was not imported to authenticate takes no place among them.
func TestCoverageLooksUpNoMoreThan256Callers(t *testing.T) {
	c := newRunsCoverage(t)
	at := time.Now().Add(-time.Minute)
	ids := make([]string, 257)
	lines := make([]string, len(ids))
	for i := range ids {
		ids[i] = fmt.Sprintf("run-%032x", i)
		lines[i] = egressLine("api.example.com", ids[i], at)
	}
	for _, n := range []int{256, 257} {
		_, rows, _ := c.rows(t, []string{"--runs", c.runs}, c.logOf(t, c.descriptor, fmt.Sprintf("log-%d", n), lines[:n]...))
		if len(rows) != 257 || rows[255] != cliRunRow(ids[255], 0, 0, 1) || slices.Contains(rows, cliRunRow(ids[256], 0, 0, 1)) {
			t.Fatalf("%d callers: %d rows, want 256 run rows and the source's", n, len(rows))
		}
		if want := cliNoRunRow(0, n-256); rows[256] != want {
			t.Errorf("%d callers: source row %q, want %q", n, rows[256], want)
		}
	}
	self, _ := supTree{dir: t.TempDir()}.egressDescriptor(t, "proxy", "CALLER_BASIS_AUTHENTICATED", "TRUST_SELF_REPORTED")
	log := c.logOf(t, self, "log-untrusted", egressLine("api.example.com", "run-00000000000000000000000000000000", at))
	importEgress(t, supTree{dir: c.dir}, c.descriptor, log, lines[1:]...)
	_, rows, _ := c.rows(t, []string{"--runs", c.runs}, log)
	if len(rows) != 257 || rows[255] != cliRunRow(ids[256], 0, 0, 1) || rows[256] != cliNoRunRow(0, 1) {
		t.Errorf("256 callers after one its line was not imported to authenticate: %d rows, row 256 %q, source row %q; "+
			"want each of the 256 looked up and only that line naming no run", len(rows), rows[min(255, len(rows)-1)], rows[len(rows)-1])
	}
}

// TestCoverageReadsASignedRunsDirectoryByItsRoster: on a signed layout read
// under the roster, root key, tenant and project, an admitted run's
// connection is attributed; one naming a run no record holds, one signed by a
// key the roster does not hold and one whose record was copied from another
// layout are each of unknown run. Without the four flags the layout is
// refused, and under them an unsigned directory is.
func TestCoverageReadsASignedRunsDirectoryByItsRoster(t *testing.T) {
	l := newJudgedLayout(t)
	c := newRunsCoverage(t)
	raw, err := os.ReadFile(c.descriptor)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, c.descriptor, strings.NewReplacer(`"acme"`, `"t1"`, `"orders"`, `"p1"`).Replace(string(raw)))
	const absent = "run-ffffffffffffffffffffffffffffffff"
	at := time.Now()
	log := c.logOf(t, c.descriptor, "log", egressLine("api.example.com", l.taken, at), egressLine("api.example.com", absent, at),
		egressLine("api.example.com", l.alien, at), egressLine("api.example.com", l.copied, at))
	judged := []string{"--runs", l.s.dir, "--roster", l.s.roster, "--root-key", l.s.root, "--tenant", "t1", "--project", "p1"}
	code, rows, _ := c.rows(t, judged, log)
	byID := map[string]string{l.taken: cliRunRow(l.taken, 1, 0, 0), absent: cliRunRow(absent, 0, 0, 1),
		l.alien: cliRunRow(l.alien, 0, 0, 1), l.copied: cliRunRow(l.copied, 0, 0, 1)}
	ids := []string{l.taken, absent, l.alien, l.copied}
	slices.Sort(ids)
	var want []string
	for _, id := range ids {
		want = append(want, byID[id])
	}
	want = append(want, cliNoRunRow(0, 0))
	if code != exitFail || strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("exit %d, rows:\n%s\nwant 1 and:\n%s", code, strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	base := []string{"coverage", "--inventory", c.inventory, "--source", c.descriptor, "--log", log}
	for name, args := range map[string][]string{
		"a signed layout with no judge":   {"--runs", l.s.dir},
		"an unsigned directory judged":    append([]string{"--runs", c.runs}, judged[2:]...),
		"a judge with no runs directory":  judged[2:],
		"two runs directories":            {"--runs", c.runs, "--runs", c.runs},
		"a runs directory that is absent": {"--runs", filepath.Join(c.dir, "absent")},
	} {
		code, stdout, stderr := invoke(t, append(base, args...)...)
		if code != exitUsage || stdout != "" || !strings.HasPrefix(stderr, brand.CLI+": coverage: ") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 refusing it", name, code, stdout, stderr)
		}
	}
}
