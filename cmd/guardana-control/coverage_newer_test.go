package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/segmentlog"
)

// appendLaterMinor appends to the log in dir a copy of its first observation
// at version 1.1 and a copy of its last import report, which closes that
// write.
func appendLaterMinor(t *testing.T, dir string) {
	t.Helper()
	live := filepath.Join(dir, segmentlog.LiveName)
	raw, err := os.ReadFile(live) //nolint:gosec // G304: the test's own log
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	obs, rep := lineStarting(lines, `{"observation":`), ""
	for _, l := range lines {
		if strings.HasPrefix(l, `{"importReport":`) {
			rep = l
		}
	}
	later := strings.Replace(obs, `"schemaVersion":"1.0"`, `"schemaVersion":"1.1"`, 1)
	if obs == "" || rep == "" || later == obs {
		t.Fatalf("no 1.0 observation and report in\n%s", raw)
	}
	f, err := os.OpenFile(live, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: the test's own log
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(later + rep); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestCoverageRefusesALogWithALineOfALaterMinor: a line of a version this
// build does not read may be a connection the map would not show, so
// coverage refuses the log, with its descriptor present or absent; the same
// log without that line is mapped.
func TestCoverageRefusesALogWithALineOfALaterMinor(t *testing.T) {
	tr := newCoverageTree(t, "")
	egress, egressLog := importFreshEgress(t, tr)
	tr.importFresh(t)
	if code, _, stderr := invoke(t, tr.args("--source", egress, "--log", egressLog)...); code == exitUsage {
		t.Fatalf("the log before the later line: exit %d, stderr %q", code, stderr)
	}
	appendLaterMinor(t, egressLog)
	code, stdout, stderr := invoke(t, tr.args("--source", egress, "--log", egressLog)...)
	want := "--log " + strconv.Quote(egressLog) + ": "
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) || !strings.Contains(stderr, "1 line(s) of a later minor") {
		t.Errorf("present descriptor: exit %d, stdout %q, stderr %q; want 2 naming the log's later line", code, stdout, stderr)
	}
	if err := os.Remove(egress); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = invoke(t, tr.args("--source", egress, "--log", egressLog)...)
	want = "--source " + strconv.Quote(egress) + ": absent, and its log holds 1 line(s) of a version this build does not read"
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("absent descriptor: exit %d, stdout %q, stderr %q; want 2 saying %q", code, stdout, stderr, want)
	}
}
