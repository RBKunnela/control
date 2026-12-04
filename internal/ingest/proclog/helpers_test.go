package proclog_test

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/ingest/proclog"
	"github.com/guardana/control/internal/observe"
)

const descSHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

var received = time.Date(2026, 10, 4, 10, 5, 0, 0, time.UTC)

func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return b
}

// loadDescriptor reads a descriptor the way a caller of this package does:
// the neutral checks, then this kind's.
func loadDescriptor(t testing.TB, name string) *observev1.SourceDescriptor {
	t.Helper()
	d, err := observe.ReadNeutral(readTestdata(t, name))
	if err != nil {
		t.Fatalf("%s: ReadNeutral: %v", name, err)
	}
	if err := proclog.Check(d); err != nil {
		t.Fatalf("%s: Check: %v", name, err)
	}
	return d
}

func host(t testing.TB) *observev1.SourceDescriptor {
	t.Helper()
	return loadDescriptor(t, "host.descriptor.json")
}

func importBytes(t testing.TB, in []byte, desc *observev1.SourceDescriptor) proclog.Batch {
	t.Helper()
	b, err := proclog.Import(bytes.NewReader(in), desc, descSHA, received)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	checkBatch(t, in, b)
	return b
}

// checkBatch holds a batch to what every import owes: each record is one the
// log's codec writes, which recomputes a process's id from its content, and
// every complete line of the input lands in exactly one of observed and
// refused, the refusals summing by reason.
func checkBatch(t testing.TB, in []byte, b proclog.Batch) {
	t.Helper()
	if b.Report == nil {
		t.Fatal("no report")
	}
	for i, o := range b.Observations {
		if _, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_Observation{Observation: o}}); err != nil {
			t.Fatalf("observation %d: %v", i, err)
		}
	}
	if _, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_ImportReport{ImportReport: b.Report}}); err != nil {
		t.Fatalf("report: %v", err)
	}
	c := b.Report.GetCounts()
	var lines uint64
	for _, c := range in {
		if c == '\n' {
			lines++
		}
	}
	var refused uint64
	for _, n := range c.GetRefusedBy() {
		refused += n
	}
	switch {
	case c.GetRead() != lines:
		t.Fatalf("read %d, the input holds %d complete lines", c.GetRead(), lines)
	case c.GetObserved()+c.GetRefused() != c.GetRead():
		t.Fatalf("observed %d + refused %d != read %d", c.GetObserved(), c.GetRefused(), c.GetRead())
	case refused != c.GetRefused():
		t.Fatalf("refused_by sums to %d, refused %d", refused, c.GetRefused())
	case uint64(len(b.Observations)) != c.GetObserved():
		t.Fatalf("%d observations, observed %d", len(b.Observations), c.GetObserved())
	}
}

type member struct{ name, raw string }

// base is a line as host.descriptor.json maps it, member by member.
var base = []member{
	{"time", `"2026-10-04T10:00:00.250Z"`},
	{"pid", `4211`},
	{"ppid", `4100`},
	{"exe", `"/usr/bin/git"`},
	{"user", `"agent"`},
}

// procLine is base with name's value replaced by raw, or the member left out
// when raw is "", and a newline.
func procLine(name, raw string) string {
	parts := make([]string, 0, len(base))
	for _, m := range base {
		v := m.raw
		if m.name == name {
			if raw == "" {
				continue
			}
			v = raw
		}
		parts = append(parts, `"`+m.name+`":`+v)
	}
	return "{" + strings.Join(parts, ",") + "}\n"
}

func one(t *testing.T, line string) proclog.Batch {
	t.Helper()
	return importBytes(t, []byte(line), host(t))
}

// refusedFor names the one reason a single-line batch was refused for, or "".
func refusedFor(t *testing.T, b proclog.Batch) string {
	t.Helper()
	by := b.Report.GetCounts().GetRefusedBy()
	if len(by) > 1 {
		t.Fatalf("refused for more than one reason: %v", by)
	}
	for reason := range by {
		return reason
	}
	return ""
}

// proc is what a test reads of one process observation.
type proc struct {
	exe, user string
	pid, ppid uint32
	at        string
}

func procOf(o *observev1.Observation) proc {
	p := o.GetProcess()
	return proc{
		exe: o.GetSubject().GetName(), user: p.GetUser(), pid: p.GetPid(), ppid: p.GetPpid(),
		at: o.GetEventTime().AsTime().UTC().Format(time.RFC3339Nano),
	}
}

func only(t *testing.T, b proclog.Batch) proc {
	t.Helper()
	if len(b.Observations) != 1 {
		t.Fatalf("%d observations, want 1; counts %v", len(b.Observations), b.Report.GetCounts())
	}
	return procOf(b.Observations[0])
}
