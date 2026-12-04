package proclog_test

import (
	"bytes"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/ingest/proclog"
	"github.com/guardana/control/internal/observe"
)

// shaped is a line and what it must become: "" for an observation, else the
// reason it is refused for.
type shaped struct{ line, reason string }

var shapes = []shaped{
	{procLine("", ""), ""},
	{procLine("pid", `"x"`), ""},
	{procLine("user", "null"), ""},
	{procLine("exe", `"/opt/agent tools/run"`), ""},
	{"\n", "not_an_object"},
	{"[]\n", "not_an_object"},
	{"{\"a\":\"\xc3\"}\n", "not_an_object"},
	{`{"a":1,"a":2}` + "\n", "duplicate_member"},
	{procLine("time", `"-"`), "time"},
	{procLine("exe", `"./run"`), "executable"},
	{`{"pad":"` + strings.Repeat("p", proclog.MaxLineBytes) + `"}` + "\n", "line_too_long"},
}

// Every line of an input lands in exactly one count, whatever the mix: the
// expected counts come from the shapes' own labels, not from the importer.
func TestEveryLineLandsInOneCount(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed, so a failing round can be replayed
	d := host(t)
	for round := range 200 {
		var in strings.Builder
		var read, observed uint64
		want := map[string]uint64{}
		for range r.IntN(20) {
			read++
			s := shapes[r.IntN(len(shapes))]
			in.WriteString(s.line)
			if s.reason == "" {
				observed++
			} else {
				want[s.reason]++
			}
		}
		if r.IntN(2) == 0 {
			in.WriteString(`{"time":"2026-10-04T10:00:00Z","exe":"/bin/tail"}`)
		}
		b := importBytes(t, []byte(in.String()), d)
		c := b.Report.GetCounts()
		if c.GetRead() != read || c.GetObserved() != observed || !maps.Equal(c.GetRefusedBy(), want) {
			t.Fatalf("round %d: read %d observed %d refused_by %v; want %d, %d, %v",
				round, c.GetRead(), c.GetObserved(), c.GetRefusedBy(), read, observed, want)
		}
	}
}

// A command line's arguments, environment and working directory never reach
// a record, nor does a mapped value the importer refused or dropped: the
// lines carry them beside every mapped member and in place of an unset one.
func TestNothingUnmappedIsCopied(t *testing.T) {
	content := `"cwd":"/home/marker-cwd","args":"marker-args","cmdline":"marker-cmdline",` +
		`"argv":["git","push","https://marker-token@git.example"],"env":{"TOKEN":"marker-env"},`
	in := `{` + content + procLine("", "")[1:] +
		`{` + content + procLine("user", "")[1:] +
		procLine("exe", `"/tmp/marker-exe/../sh"`) +
		procLine("user", `"marker-user\u0007"`) +
		procLine("pid", `"marker-pid"`)
	b := importBytes(t, []byte(in), host(t))
	if len(b.Observations) != 4 {
		t.Fatalf("%d observations, want 4; counts %v", len(b.Observations), b.Report.GetCounts())
	}
	if got := procOf(b.Observations[1]).user; got != "" {
		t.Fatalf("an unmapped member stood in for the user: %q", got)
	}
	var out bytes.Buffer
	for _, o := range b.Observations {
		line, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_Observation{Observation: o}})
		if err != nil {
			t.Fatal(err)
		}
		out.Write(line)
	}
	line, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_ImportReport{ImportReport: b.Report}})
	if err != nil {
		t.Fatal(err)
	}
	out.Write(line)
	if s := strings.ToLower(out.String()); strings.Contains(s, "marker") {
		t.Fatalf("an unmapped or refused value reached a record:\n%s", out.String())
	}
}

// FuzzImport: any input imports without an error from a reader that cannot
// fail, every record it yields is a valid log line, and every complete line
// lands in exactly one count.
func FuzzImport(f *testing.F) {
	names, err := filepath.Glob(filepath.Join("testdata", "*.jsonl"))
	if err != nil || len(names) == 0 {
		f.Fatalf("no seeds: %v", err)
	}
	for _, name := range names {
		b, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	for _, s := range shapes {
		f.Add([]byte(s.line))
	}
	d := host(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		b, err := proclog.Import(bytes.NewReader(in), d, descSHA, received)
		if err != nil {
			t.Fatalf("Import: %v", err)
		}
		checkBatch(t, in, b)
	})
}
