package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/segmentlog"
)

// The process importer's own fixtures: a host sensor's log of three
// processes, each with arguments, environment and working directory beside
// the mapped members, and its independent descriptor.
const (
	hostLog        = "../../internal/ingest/proclog/testdata/host.jsonl"
	hostDescriptor = "../../internal/ingest/proclog/testdata/host.descriptor.json"
)

// processTree is newObserveTree with the host descriptor, its trust set to
// trust, and the host log at mode.
func processTree(t *testing.T, trust string, mode os.FileMode) observeTree {
	t.Helper()
	tr := newObserveTree(t)
	raw, err := os.ReadFile(hostDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, tr.source, strings.Replace(string(raw), `"TRUST_INDEPENDENT"`, `"`+trust+`"`, 1))
	copyFixture(t, hostLog, tr.input, mode)
	chmod(t, tr.input, mode)
	return tr
}

func TestObserveImportOfAProcessLogPrintsItsLabels(t *testing.T) {
	tr := processTree(t, "TRUST_INDEPENDENT", 0o600)
	code, stdout, stderr := invoke(t, tr.importArgs()...)
	const want = "lines_read: 3\nobserved: 3\nwritten: 3\nduplicate: 0\nconflict: 0\nrefused: 0\nstrings_dropped: 0\n"
	if code != exitOK || stderr != "" || stdout != want {
		t.Fatalf("exit %d, stderr %q, stdout\n%s\nwant 0 and\n%s", code, stderr, stdout, want)
	}
	live, err := os.ReadFile(filepath.Join(tr.log, segmentlog.LiveName))
	if err != nil {
		t.Fatal(err)
	}
	if s := string(live); strings.Contains(s, "placeholder") || strings.Contains(s, "argv") || strings.Contains(s, "/home/agent") {
		t.Fatalf("a command line's content reached the log:\n%s", s)
	}
}

// Independent trust states that the agent cannot write the host log, so an
// input group or others can write is refused and nothing is written, as for
// egress; the same input under platform trust, or owner-only under
// independent, is imported.
func TestObserveImportRefusesAnIndependentProcessInputOthersCanWrite(t *testing.T) {
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666} {
		tr := processTree(t, "TRUST_INDEPENDENT", mode)
		code, stdout, stderr := invoke(t, tr.importArgs()...)
		want := fmt.Sprintf("input %s: files: the mode gives access the caller forbids: mode %04o", strconv.Quote(tr.input), mode)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want 2 saying %q", mode, code, stdout, stderr, want)
		}
		if _, err := os.Stat(filepath.Join(tr.log, segmentlog.ManifestName)); err == nil {
			t.Errorf("%v: the log was written", mode)
		}
	}
	for name, c := range map[string]struct {
		trust string
		mode  os.FileMode
	}{"platform, group-writable": {"TRUST_PLATFORM", 0o620}, "independent, writable by its owner alone": {"TRUST_INDEPENDENT", 0o644}} {
		tr := processTree(t, c.trust, c.mode)
		if code, stdout, stderr := invoke(t, tr.importArgs()...); code != exitOK || counted(t, stdout, "written") != 3 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 0 with three written", name, code, stdout, stderr)
		}
	}
}

// importFreshProcesses writes the host descriptor and a log of git, curl and
// one line whose executable is relative, every line dated within the last
// two seconds, into tr's directory and imports them. The refused line makes
// the import exit 1.
func importFreshProcesses(t *testing.T, tr coverageTree) (descriptor, log string) {
	t.Helper()
	raw, err := os.ReadFile(hostDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, log = filepath.Join(tr.dir, "host.json"), filepath.Join(tr.dir, "host-log")
	writeFixture(t, descriptor, string(raw))
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-2 * time.Second).UTC()
	var in strings.Builder
	for i, exe := range []string{"/usr/bin/git", "/usr/bin/curl", "curl"} {
		fmt.Fprintf(&in, `{"time":%q,"pid":%d,"exe":%q,"argv":["placeholder"]}`+"\n",
			at.Add(time.Duration(i)*100*time.Millisecond).Format(time.RFC3339Nano), 100+i, exe)
	}
	input := filepath.Join(tr.dir, "host.jsonl")
	writeFixture(t, input, in.String())
	if code, stdout, stderr := invoke(t, "observe", "import", "--source", descriptor, "--log", log, input); code != exitFail || counted(t, stdout, "written") != 2 {
		t.Fatalf("import: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	return descriptor, log
}

// The host log imported fresh, and an inventory that declares git and not
// curl: git is observed by the independent source, curl is an undeclared row,
// and the refused line a row of its own, so coverage exits 1.
func TestCoverageOfAnImportedProcessLog(t *testing.T) {
	tr := newCoverageTree(t, `, {"id":"git","kind":"process","name":"/usr/bin/git","sources":[{"source_id":"host-processes","name":"/usr/bin/git"}]}`)
	host, hostLog := importFreshProcesses(t, tr)
	tr.importFresh(t)
	code, stdout, stderr := invoke(t, tr.args("--source", host, "--log", hostLog)...)
	if code != exitFail || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	lines := outputLines(stdout)
	if got, want := lineStarting(lines, "git "), "git observed, independent (unsigned descriptor): sources host-processes"; got != want {
		t.Errorf("declared line %q, want %q", got, want)
	}
	undeclared := lineStarting(lines, "undeclared process ")
	if !strings.HasPrefix(undeclared, "undeclared process /usr/bin/curl: observed by host-processes: independent (unsigned descriptor), last heard ") ||
		!strings.HasSuffix(undeclared, "; 1 process") {
		t.Errorf("undeclared row %q", undeclared)
	}
	const refused = "refused process by host-processes: 1 line refused, so their processes are unknown: executable 1"
	if got := lineStarting(lines, "refused process "); got != refused || lines[len(lines)-2] != refused {
		t.Errorf("refused row %q before the standing row %q, want %q", got, lines[len(lines)-2], refused)
	}
	if row := lineStarting(lines, "undeclared process /usr/bin/git"); row != "" {
		t.Errorf("a declared executable has an undeclared row: %q", row)
	}
}

// A removed process descriptor whose log holds processes, or a present one
// that no longer names them, would hide every executable they ran and every
// line refused, so coverage refuses either, exit 2.
func TestCoverageRefusesProcessRecordsNoDescriptorNames(t *testing.T) {
	host, err := os.ReadFile(hostDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		rewrite func(t *testing.T, path string)
		want    string
	}{
		"removed": {func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, `absent, and its log holds records of kind "host-process-events", whose executables and refused lines the map would not show`},
		"its id renamed": {func(t *testing.T, path string) {
			writeFixture(t, path, strings.Replace(string(host), `"host-processes"`, `"host-renamed"`, 1))
		}, `its log holds records of kind "host-process-events" of source "host-processes"`},
		"an OpenTelemetry descriptor under its id": {func(t *testing.T, path string) { otelDescriptorAs(t, path, "host-processes") },
			`its log holds records of kind "host-process-events" of source "host-processes"`},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newCoverageTree(t, "")
			descriptor, log := importFreshProcesses(t, tr)
			tr.importFresh(t)
			c.rewrite(t, descriptor)
			code, stdout, stderr := invoke(t, tr.args("--source", descriptor, "--log", log)...)
			want := "--source " + strconv.Quote(descriptor) + ": " + c.want
			if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 2 saying %q", code, stdout, stderr, want)
			}
		})
	}
}
