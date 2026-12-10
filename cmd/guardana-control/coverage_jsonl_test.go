package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/guardana/control/internal/coverage"
)

// topRows counts the lines of a text map that are rows of their own, not a
// path's plane, source or join line printed under it.
func topRows(stdout string) int {
	n := 0
	for _, l := range outputLines(stdout) {
		if !strings.HasPrefix(l, "  ") {
			n++
		}
	}
	return n
}

// TestCoverageFormatJSONLPrintsARowPerTextRow: over one tree the text is
// the default and --format text prints it unchanged, and --format jsonl
// prints a JSON line per row of the text and its summary, with the same
// exit status, both when the map has gaps and when it has none.
func TestCoverageFormatJSONLPrintsARowPerTextRow(t *testing.T) {
	for name, morePaths := range map[string]string{
		"covered":  "",
		"gapped":   `, {"id":"egress.api","kind":"egress","host":"api.example"}`,
		"two gaps": `, {"id":"egress.api","kind":"egress","host":"api.example"}, {"id":"billing","kind":"http_api","name":"billing"}`,
	} {
		tr := newCoverageTree(t, morePaths)
		tr.importFresh(t)
		textCode, text, stderr := invoke(t, tr.args()...)
		if stderr != "" {
			t.Fatalf("%s: text: exit %d, stderr %q", name, textCode, stderr)
		}
		namedCode, named, _ := invoke(t, tr.args("--format", "text")...)
		if namedCode != textCode || named != text {
			t.Errorf("%s: --format text printed\n%s(exit %d), the default\n%s(exit %d)", name, named, namedCode, text, textCode)
		}
		code, out, stderr := invoke(t, tr.args("--format", "jsonl")...)
		if code != textCode || stderr != "" {
			t.Fatalf("%s: jsonl: exit %d, want %d; stderr %q", name, code, textCode, stderr)
		}
		matchesText(t, name, text, textCode, out)
	}
}

// matchesText holds the JSON lines out to the text map printed with exit
// textCode: a row per top-level text row, a gap row exactly when the map
// exits 1, and the exit status in the summary.
func matchesText(t *testing.T, name, text string, textCode int, out string) {
	t.Helper()
	rows, err := coverage.ReadJSONLines(strings.NewReader(out))
	if err != nil {
		t.Fatalf("%s: ReadJSONLines: %v\n%s", name, err, out)
	}
	if len(rows) != topRows(text) {
		t.Errorf("%s: %d JSON rows for %d text rows\n%s\n%s", name, len(rows), topRows(text), text, out)
	}
	gaps := 0
	for _, r := range rows {
		if r.Gap {
			gaps++
		}
	}
	if want := map[int]bool{0: false, 1: true}[textCode]; (gaps > 0) != want {
		t.Errorf("%s: %d gap row(s) with exit %d", name, gaps, textCode)
	}
	if want := `"exit_status":` + strconv.Itoa(textCode); !strings.Contains(out, want) {
		t.Errorf("%s: the summary does not hold %s\n%s", name, want, out)
	}
}

// TestCoverageRefusesAnUnknownFormat: a --format other than text or jsonl
// is refused before any input is read, and prints no map.
func TestCoverageRefusesAnUnknownFormat(t *testing.T) {
	tr := newCoverageTree(t, "")
	for _, format := range []string{"json", "JSONL", ""} {
		code, out, stderr := invoke(t, tr.args("--format", format)...)
		if code != coverage.ExitRefused || out != "" || !strings.Contains(stderr, "--format text or jsonl") {
			t.Errorf("--format %q: exit %d, stdout %q, stderr %q", format, code, out, stderr)
		}
	}
}
