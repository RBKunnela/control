package checkpointfile_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/trailfile"
)

// trailOf is n evidence lines of one request, each with its line end.
func trailOf(t *testing.T, n int) (file []byte, lines [][]byte) {
	t.Helper()
	for i := range n {
		ev := &controlv1.Event{EventId: fmt.Sprintf("e-%d", i), Kind: controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED,
			RequestId: "req-é", TenantId: "acme", ProjectId: "orders", SchemaVersion: "1.0", OccurredAt: timestamppb.New(time.Date(2026, 12, 1, 10, 0, i, 0, time.UTC))}
		var buf bytes.Buffer
		if err := evidence.EncodeJSONL(&buf, []*controlv1.Event{ev}); err != nil {
			t.Fatal(err)
		}
		file = append(file, buf.Bytes()...)
		lines = append(lines, bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	}
	return file, lines
}

// exported is the evidence export the trail export writes of file under q.
func exported(t *testing.T, file []byte, q trailfile.Query) string {
	t.Helper()
	var buf bytes.Buffer
	if _, err := trailfile.Export(trailfile.Source{Name: "trail.jsonl", R: bytes.NewReader(file), Size: int64(len(file))}, q, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func readEvidence(t *testing.T, export string) checkpoint.Export {
	t.Helper()
	x, err := checkpointfile.ReadEvidenceExport(strings.NewReader(export), 10)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// TestTheEvidenceExportReadsAsTheTrailExportWritesIt: each event member is
// the line's bytes as they stand, and the trailer's cursor is the next
// export's start.
func TestTheEvidenceExportReadsAsTheTrailExportWritesIt(t *testing.T) {
	file, lines := trailOf(t, 3)
	x := readEvidence(t, exported(t, file, trailfile.Query{Limit: 10}))
	if !x.EndReached || len(x.Events) != 3 {
		t.Fatalf("whole export %+v", x)
	}
	for i := range lines {
		if !bytes.Equal(x.Events[i], lines[i]) {
			t.Errorf("event %d is %s, want the line %s", i, x.Events[i], lines[i])
		}
	}
	if y := readEvidence(t, exported(t, file, trailfile.Query{Limit: 10, After: x.NextCursor})); y.After != x.NextCursor {
		t.Errorf("an export after a cursor starts at %q, want %q", y.After, x.NextCursor)
	}
}

// TestAPageOfTheEvidenceExportSaysWhereItStoppedAndWhatItAsked: a page cut
// by its limit has not reached the end, and a filtered export carries its
// filters.
func TestAPageOfTheEvidenceExportSaysWhereItStoppedAndWhatItAsked(t *testing.T) {
	file, _ := trailOf(t, 3)
	x := readEvidence(t, exported(t, file, trailfile.Query{Limit: 2}))
	if x.After != "" || x.Source == "" || x.NextCursor == "" || x.EndReached || len(x.Events) != 2 {
		t.Errorf("first page %+v", x)
	}
	x = readEvidence(t, exported(t, file, trailfile.Query{Limit: 10, Runs: []string{"run-1"}, Kinds: []string{"EVENT_KIND_ACTION_PROPOSED"}}))
	if f := x.Filters; len(x.Events) != 0 || !slices.Equal(f.Runs, []string{"run-1"}) ||
		!slices.Equal(f.Kinds, []string{"EVENT_KIND_ACTION_PROPOSED"}) || f.Requests != nil {
		t.Errorf("a filtered export %+v", x)
	}
}

func TestTheEvidenceExportReaderRefuses(t *testing.T) {
	file, _ := trailOf(t, 2)
	g := exported(t, file, trailfile.Query{Limit: 10})
	header := strings.SplitN(g, "\n", 2)[0] + "\n"
	trailer := g[strings.LastIndex(g[:len(g)-1], "\n")+1:]
	for name, c := range map[string]struct {
		in    string
		limit int
	}{
		"empty":          {"", 10},
		"no trailer":     {g[:len(g)-len(trailer)], 10},
		"cut short":      {g[:len(g)-1], 10},
		"after trailer":  {g + trailer, 10},
		"other major":    {strings.Replace(g, `"version":"1.1"`, `"version":"2.0"`, 1), 10},
		"other format":   {strings.Replace(g, "evidence-export", "findings-export", 1), 10},
		"counts":         {strings.Replace(g, `"event":2`, `"event":1`, 1), 10},
		"unknown type":   {header + `{"type":"note"}` + "\n" + g[len(header):], 10},
		"member twice":   {strings.Replace(g, `{"type":"event",`, `{"type":"event","offset":0,`, 1), 10},
		"no header":      {g[len(header):], 10},
		"over limit":     {g, 1},
		"no pruned":      {strings.Replace(g, `"pruned_before":0,`, ``, 1), 10},
		"too long":       {header + strings.Repeat(" ", checkpointfile.MaxEvidenceLineBytes+1) + "\n", 10},
		"gap reason":     {header + `{"type":"gap","offset":0,"reason":"odd"}` + "\n" + g[len(header):], 10},
		"null":           {strings.Replace(g, `"end_reached":true`, `"end_reached":null`, 1), 10},
		"empty after":    {strings.Replace(g, `"query":{`, `"query":{"after":"",`, 1), 10},
		"filter of ints": {strings.Replace(g, `"query":{`, `"query":{"run":[1],`, 1), 10},
	} {
		if _, err := checkpointfile.ReadEvidenceExport(strings.NewReader(c.in), c.limit); !errors.Is(err, checkpointfile.ErrEvidence) {
			t.Errorf("%s: %v, want ErrEvidence", name, err)
		}
	}
	old := strings.Replace(strings.Replace(g, `"version":"1.1"`, `"version":"1.0"`, 1), `"pruned_before":0,`, ``, 1)
	if _, err := checkpointfile.ReadEvidenceExport(strings.NewReader(old), 10); err != nil {
		t.Errorf("a 1.0 export, which names no pruned_before: %v", err)
	}
}
