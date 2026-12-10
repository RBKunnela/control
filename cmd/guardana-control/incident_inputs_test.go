package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/findinglog"
	"github.com/guardana/control/internal/reaction/stoplist"
	"github.com/guardana/control/internal/segmentlog"
)

// exportOf runs incident export of finding n of acme/orders over the inputs
// args name.
func exportOf(t *testing.T, n int, args ...string) (int, string, string) {
	t.Helper()
	return invoke(t, append([]string{"incident", "export", "--tenant", "acme", "--project", "orders", "--finding", fid(n)}, args...)...)
}

// appendTail appends tail to the file at path, as a writer stopped part way
// through an append leaves it.
func appendTail(t *testing.T, path, tail string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: a file of the test's own log
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(tail); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// wantInput holds the input id of the package to a state and exactly gaps.
func wantInput(t *testing.T, what string, code int, stdout, stderr, id, state string, gaps ...string) {
	t.Helper()
	got := incidentInput(readIncident(t, code, stdout, stderr), id)
	if got.State != state || !slices.Equal(got.Gaps, gaps) {
		t.Errorf("%s: input %s is %s with gaps %q, want %s with %q", what, id, got.State, got.Gaps, state, gaps)
	}
}

// TestIncidentExportStatesAFindingsLogReadInPart: a findings log one
// segment of which was pruned, and one whose live segment ends in part of a
// write, are each gapped, naming what was not read; the same log whole is
// complete.
func TestIncidentExportStatesAFindingsLogReadInPart(t *testing.T) {
	tr := newStopTree(t)
	pruned := ownerDir(t, filepath.Join(tr.dir, "pruned"))
	sealedFindings(t, pruned, finding(1, tr.open, denial, confirmed), finding(4, tr.second, outside, confirmed))
	if _, err := segmentlog.Prune(pruned, 1, findinglog.MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	whole := tr.findingsDir(t, "whole", finding(4, tr.second, outside, confirmed))
	torn := tr.findingsDir(t, "torn", finding(4, tr.second, outside, confirmed))
	appendTail(t, filepath.Join(torn, segmentlog.LiveName), `{"findingRecord":`)
	code, stdout, stderr := exportOf(t, 4, "--findings", whole)
	wantInput(t, "a whole findings log", code, stdout, stderr, "findings-1", "complete")
	code, stdout, stderr = exportOf(t, 4, "--findings", pruned)
	wantInput(t, "a findings log one segment of which was pruned", code, stdout, stderr, "findings-1", "gapped", "1 segment(s) pruned")
	code, stdout, stderr = exportOf(t, 4, "--findings", torn)
	wantInput(t, "a findings log ending in part of a write", code, stdout, stderr, "findings-1", "gapped",
		"17 byte(s) after the last committed write: a write no report closes")
}

// TestIncidentExportStatesAReviewsLogEndingInPartOfALine: the bytes after
// the reviews log's last whole line make it gapped, naming them.
func TestIncidentExportStatesAReviewsLogEndingInPartOfALine(t *testing.T) {
	tr := newIncidentTree(t)
	appendTail(t, filepath.Join(tr.reviews, segmentlog.LiveName), `{"kind":`)
	code, stdout, stderr := tr.export(t, "--finding", fid(1))
	wantInput(t, "a reviews log ending in part of a line", code, stdout, stderr, "reviews", "gapped", "8 byte(s) after the last whole line")
}

// TestIncidentExportStatesWhetherATrailExportIsWhole: an export that
// reached the end of its trail unfiltered is complete; a filtered one and
// one cut short before its trailer are gapped, naming why.
func TestIncidentExportStatesWhetherATrailExportIsWhole(t *testing.T) {
	tr := newStopTree(t)
	log := tr.findingsDir(t, "log", finding(1, tr.open, denial, confirmed))
	header := func(query string) string {
		return fmt.Sprintf(`{"type":"header","format":%q,"version":"1.0","file":"gateway.trail",`+
			`"source":"57f7f9c13a3299681c3a7122a448585ec8e5984f4c854f0c3dd54b08c997e2a3","query":%s}`, brand.OTelNamespace+".evidence-export", query)
	}
	event := `{"type":"event","offset":0,"cursor":"c","event":{"eventId":"e1","kind":"EVENT_KIND_POLICY_DECIDED",` +
		`"occurredAt":"2026-12-01T10:00:00Z","schemaVersion":"1.0"}}`
	trailer := `{"type":"trailer","next_cursor":"c","end_reached":true,"tail_bytes":0,"writer_held":false,` +
		`"counts":{"event":1,"gap":0,"duplicate":0},"scanned_bytes":0,"dedup_scope":"export"}`
	for name, c := range map[string]struct {
		lines []string
		state string
		gaps  []string
	}{
		"a whole export":      {[]string{header(`{"limit":1000}`), event, trailer}, "complete", nil},
		"a filtered export":   {[]string{header(`{"limit":1000,"kind":["EVENT_KIND_POLICY_DECIDED"]}`), event, trailer}, "gapped", []string{"it is filtered"}},
		"an export cut short": {[]string{header(`{"limit":1000}`), event}, "gapped", []string{"it has no trailer: it was cut short"}},
	} {
		path := filepath.Join(tr.dir, strings.ReplaceAll(name, " ", "-")+".jsonl")
		writeFixture(t, path, strings.Join(c.lines, "\n")+"\n")
		code, stdout, stderr := exportOf(t, 1, "--findings", log, "--evidence", path)
		wantInput(t, name, code, stdout, stderr, "trail", c.state, c.gaps...)
	}
}

// rewriteStops replaces the lines of tr's stop list with what edit makes of
// them, each line without its newline.
func rewriteStops(t *testing.T, tr incidentTree, edit func([]string) []string) {
	t.Helper()
	path := filepath.Join(tr.stops, stoplist.FileName)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own stop list
	if err != nil {
		t.Fatal(err)
	}
	lines := edit(strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n"))
	body := ""
	if len(lines) > 0 {
		body = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestIncidentExportStatesAStopListItCouldNotReadWhole: a line ParseLine
// refuses in the middle of the list and a second header are each named
// unread, and a list with no line or whose first line is not a header says
// no header opens it; each is gapped, and the lines read are carried.
func TestIncidentExportStatesAStopListItCouldNotReadWhole(t *testing.T) {
	for name, c := range map[string]struct {
		edit  func([]string) []string
		stops int
		gaps  []string
	}{
		"a line refused in the middle": {func(ls []string) []string { return slices.Insert(ls, 1, `{"kind":"nonsense"}`) }, 1,
			[]string{"line 2 could not be read"}},
		"a second header": {func(ls []string) []string { return slices.Insert(ls, 2, ls[0]) }, 1, []string{"line 3 could not be read"}},
		"no header":       {func(ls []string) []string { return ls[1:] }, 1, []string{"no header line opens the list"}},
		"no line":         {func([]string) []string { return nil }, 0, []string{"no header line opens the list"}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newIncidentTree(t)
			rewriteStops(t, tr, c.edit)
			p := tr.read(t, "--finding", fid(1))
			if got := incidentInput(p, "stops"); got.State != "gapped" || !slices.Equal(got.Gaps, c.gaps) {
				t.Errorf("stops is %s with gaps %q, want gapped with %q", got.State, got.Gaps, c.gaps)
			}
			if len(p.Stops) != c.stops || c.stops > 0 && p.Stops[0].FindingID != fid(1) {
				t.Errorf("stops %+v, want %d of %s", p.Stops, c.stops, fid(1))
			}
		})
	}
}

// removeFirstSegment removes the first sealed segment of the log in dir.
func removeFirstSegment(t *testing.T, dir string) {
	t.Helper()
	segments, err := filepath.Glob(filepath.Join(dir, "segment-*.jsonl"))
	if err != nil || len(segments) == 0 {
		t.Fatalf("no sealed segment in %s: %v", dir, err)
	}
	slices.Sort(segments)
	if err := os.Remove(segments[0]); err != nil {
		t.Fatal(err)
	}
}

// TestIncidentExportRefusesAnInputItCannotRead: an input is missing only
// when the path given does not exist. A reviews or findings log whose
// manifest names a segment no longer there, a findings directory holding no
// log, and a stops directory holding no list each refuse the export, which
// writes nothing.
func TestIncidentExportRefusesAnInputItCannotRead(t *testing.T) {
	tr := newIncidentTree(t)
	sealClaims(t, tr.reviews, 2, 3)
	removeFirstSegment(t, tr.reviews)
	findings := ownerDir(t, filepath.Join(tr.dir, "sealed"))
	sealedFindings(t, findings, finding(1, tr.open, denial, confirmed), finding(4, tr.second, outside, confirmed))
	removeFirstSegment(t, findings)
	empty := ownerDir(t, filepath.Join(tr.dir, "empty"))
	for name, c := range map[string]struct {
		args []string
		says string
	}{
		"a reviews log missing a segment":  {[]string{"--findings", tr.log, "--reviews", tr.reviews}, "--reviews "},
		"a findings log missing a segment": {[]string{"--findings", tr.log, "--findings", findings}, "--findings "},
		"a findings directory with no log": {[]string{"--findings", tr.log, "--findings", empty}, "--findings "},
		"a stops directory with no list":   {[]string{"--findings", tr.log, "--stops", empty}, "--stops "},
	} {
		code, stdout, stderr := exportOf(t, 1, c.args...)
		if code != exitFail || stdout != "" || !strings.Contains(stderr, c.says) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 1, nothing and %q", name, code, stdout, stderr, c.says)
		}
	}
}

// TestIncidentExportTakesEachOtherInputOnce: a second --reviews, --evidence,
// --coverage, --stops or --preset is a usage error naming the flag, which
// would otherwise replace the first without a word.
func TestIncidentExportTakesEachOtherInputOnce(t *testing.T) {
	tr := newStopTree(t)
	for _, flag := range []string{"reviews", "evidence", "coverage", "stops", "preset"} {
		code, stdout, stderr := exportOf(t, 1, "--findings", tr.findings, "--"+flag, filepath.Join(tr.dir, "a"), "--"+flag, filepath.Join(tr.dir, "b"))
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, "-"+flag) || !strings.Contains(stderr, "given twice") {
			t.Errorf("--%s given twice: exit %d, stdout %q, stderr %q; want 2 naming the flag", flag, code, stdout, stderr)
		}
	}
}
