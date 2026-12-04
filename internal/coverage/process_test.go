package coverage_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/coverage"
	"github.com/guardana/control/internal/ingest"
	"github.com/guardana/control/internal/observe"
)

const processKind = "host-process-events"

var processes int

// started is a process observation of exe by source, a minute before now,
// with an id no other started has.
func started(source, exe string) *observev1.Record {
	processes++
	return &observev1.Record{Record: &observev1.Record_Observation{Observation: &observev1.Observation{
		SchemaVersion: "0.4", ObservationId: fmt.Sprintf("obs-p%d", processes),
		TenantId: "t1", ProjectId: "p1",
		Source:       &observev1.SourceRef{SourceId: source, Trust: independent, Kind: processKind},
		ReceivedTime: at(-30 * time.Second), EventTime: at(-time.Minute),
		Subject:     &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_PROCESS, Name: exe},
		Correlation: &observev1.Correlation{Basis: observev1.Basis_BASIS_NONE},
		Stage:       observev1.Stage_STAGE_INDIRECT,
		Process:     &observev1.Process{Pid: 7},
	}}}
}

// processSource is an independent host-process-events source, sampling
// completely, last heard ten seconds before now.
func processSource(id string, records ...*observev1.Record) coverage.Source {
	d := descriptor(id, independent)
	d.SchemaVersion, d.Kind, d.Sampling = "0.3", processKind, observev1.Sampling_SAMPLING_COMPLETE
	heard := report(id, at(-10*time.Second), at(-10*time.Second))
	heard.GetImportReport().Source.Kind = processKind
	heard.GetImportReport().SchemaVersion = "0.4"
	return coverage.Source{Descriptor: d, Records: append([]*observev1.Record{heard}, records...)}
}

// processInventory declares one process path, /usr/bin/git, named by source
// h1.
func processInventory(t testing.TB) *coverage.Inventory {
	t.Helper()
	return mustInventory(t, `{"schema_version":"0.1","paths":[{"id":"git","kind":"process","name":"/usr/bin/git",`+
		`"sources":[{"source_id":"h1","name":"/usr/bin/git"}]}]}`)
}

func TestAProcessPathIsObservedByAProcess(t *testing.T) {
	r := mustMap(t, coverage.Input{Inventory: processInventory(t),
		Sources: []coverage.Source{processSource("h1", started("h1", "/usr/bin/git"))}})
	want := []string{
		"git observed, independent (unsigned descriptor): sources h1",
		"  source h1: observed, independent (unsigned descriptor): last heard 2026-10-05T11:59:50Z, heartbeat 300 s",
		"undeclared paths: unknown",
	}
	if got := r.Lines(); joined(got) != joined(want) {
		t.Errorf("lines:\n%s\nwant:\n%s", joined(got), joined(want))
	}
	if got := coverage.ExitStatus(r, nil); got != coverage.ExitCovered {
		t.Errorf("exit %d, want %d", got, coverage.ExitCovered)
	}
}

// A tool of the executable's name, a process of another executable, and a
// connection to a host of that name each leave the path not covered: only a
// process whose subject is the path's executable, byte for byte, observes it.
func TestOnlyAProcessOfTheExecutableObservesAProcessPath(t *testing.T) {
	cases := map[string]*observev1.Record{
		"a tool of its name":       obs{source: "h1", name: "/usr/bin/git"}.record(),
		"another executable":       started("h1", "/usr/bin/gitk"),
		"a differently cased path": started("h1", "/usr/bin/Git"),
		"a connection of its name": conn("h1", "/usr/bin/git", 443),
	}
	for name, rec := range cases {
		t.Run(name, func(t *testing.T) {
			r := mustMap(t, coverage.Input{Inventory: processInventory(t),
				Sources: []coverage.Source{processSource("h1", rec)}})
			p := r.Paths[0]
			if p.State != coverage.NotCovered || p.Sources[0].Basis != "live, and no observation of the path: last heard 2026-10-05T11:59:50Z, heartbeat 300 s" {
				t.Fatalf("%v: %+v", p.State, p.Sources)
			}
		})
	}
}

// A process observation counts for no path but a process path: a tool path
// named as the executable stays not covered.
func TestAProcessNeverObservesAToolPath(t *testing.T) {
	inv := mustInventory(t, `{"schema_version":"0.1","paths":[{"id":"gh","kind":"mcp_tool","upstream":"github",`+
		`"tool":"/usr/bin/git","sources":[{"source_id":"h1","name":"/usr/bin/git"}]}]}`)
	r := mustMap(t, coverage.Input{Inventory: inv,
		Sources: []coverage.Source{processSource("h1", started("h1", "/usr/bin/git"))}})
	if p := r.Paths[0]; p.State != coverage.NotCovered {
		t.Fatalf("a tool path: %v, want not covered", p.State)
	}
}

func TestReadInventoryHoldsAProcessToItsExecutable(t *testing.T) {
	doc := func(path string) string { return `{"schema_version":"0.1","paths":[` + path + `]}` }
	cases := map[string]struct{ doc, says string }{
		"a bare name":        {doc(`{"id":"a","kind":"process","name":"bash"}`), "name: "},
		"a relative path":    {doc(`{"id":"a","kind":"process","name":"bin/bash"}`), "name: "},
		"a dot-dot":          {doc(`{"id":"a","kind":"process","name":"/usr/../bin/bash"}`), "name: "},
		"a trailing slash":   {doc(`{"id":"a","kind":"process","name":"/bin/bash/"}`), "name: "},
		"a trailing space":   {doc(`{"id":"a","kind":"process","name":"/bin/bash "}`), "name: "},
		"a server address":   {doc(`{"id":"a","kind":"process","name":"/bin/bash","sources":[{"source_id":"h1","name":"/bin/bash","server_address":"h"}]}`), "server_address: "},
		"another executable": {doc(`{"id":"a","kind":"process","name":"/bin/bash","sources":[{"source_id":"h1","name":"/bin/sh"}]}`), "sources[0]: name: "},
		"a bare source name": {doc(`{"id":"a","kind":"process","name":"/bin/bash","sources":[{"source_id":"h1","name":"bash"}]}`), "sources[0]: name: "},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			inv, err := coverage.ReadInventory([]byte(tc.doc))
			if !errors.Is(err, coverage.ErrInventory) || inv != nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("ReadInventory = %+v, %v; want ErrInventory saying %q", inv, err, tc.says)
			}
		})
	}
	inv := mustInventory(t, doc(`{"id":"a","kind":"process","name":"/opt/agent tools/run","sources":[{"source_id":"h1","name":"/opt/agent tools/run"}]}`))
	if got := inv.Paths[0].Sources[0]; got != (coverage.PathSource{SourceID: "h1", Name: "/opt/agent tools/run"}) {
		t.Fatalf("source %+v", got)
	}
}

// importedProcesses is source h1 as the importer's host fixture descriptor
// declares it, holding what the importer made of log.
func importedProcesses(t *testing.T, log string) coverage.Source {
	t.Helper()
	raw, err := os.ReadFile("../ingest/proclog/testdata/host.descriptor.json")
	if err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{`"tenant-a"`: `"t1"`, `"project-a"`: `"p1"`, `"host-processes"`: `"h1"`} {
		raw = bytes.ReplaceAll(raw, []byte(from), []byte(to))
	}
	d, err := ingest.ReadDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	kind, _ := ingest.Lookup(d.GetKind())
	b, err := kind.Import(strings.NewReader(log), d, observe.DescriptorSHA256(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	var records []*observev1.Record
	for _, o := range b.Observations {
		records = append(records, &observev1.Record{Record: &observev1.Record_Observation{Observation: o}})
	}
	records = append(records, &observev1.Record{Record: &observev1.Record_ImportReport{ImportReport: b.Report}})
	for _, r := range records {
		if _, err := observe.MarshalLine(r); err != nil {
			t.Fatalf("a record the log would refuse: %v", err)
		}
	}
	return coverage.Source{Descriptor: d, Records: records}
}

func execLine(exe string) string {
	return fmt.Sprintf(`{"time":%q,"pid":7,"exe":%s,"argv":["placeholder"]}`+"\n", rfc(-time.Minute), exe)
}

// A process whose executable the importer refused is one nobody can say a
// path covers: the refusals make a row of their own, and the exit 1.
func TestRefusedProcessLinesAreARowOfTheirOwn(t *testing.T) {
	inv := processInventory(t)
	clean := mustMap(t, coverage.Input{Inventory: inv, Sources: []coverage.Source{importedProcesses(t, execLine(`"/usr/bin/git"`))}})
	if got := coverage.ExitStatus(clean, nil); got != coverage.ExitCovered || len(clean.Refused) != 0 {
		t.Fatalf("the declared executable alone: exit %d, refused %+v", got, clean.Refused)
	}
	log := execLine(`"/usr/bin/git"`) + execLine(`"git"`) + execLine(`"/tmp/../bin/sh"`) + execLine(`null`) + "not json\n"
	r := mustMap(t, coverage.Input{Inventory: inv, Sources: []coverage.Source{importedProcesses(t, log)}})
	want := []string{
		"git observed, independent (unsigned descriptor): sources h1",
		"  source h1: observed, independent (unsigned descriptor): last heard 2026-10-05T11:59:00Z, heartbeat 300 s",
		"refused process by h1: 4 lines refused, so their processes are unknown: executable 3, not_an_object 1",
		"undeclared paths: unknown",
	}
	if got := r.Lines(); joined(got) != joined(want) {
		t.Errorf("lines:\n%s\nwant:\n%s", joined(got), joined(want))
	}
	if got := coverage.ExitStatus(r, nil); got != coverage.ExitGaps {
		t.Errorf("exit %d, want %d", got, coverage.ExitGaps)
	}
}

func TestUndeclaredExecutablesAreListed(t *testing.T) {
	lowered := started("h2", "/usr/bin/curl")
	lowered.GetObservation().Source.Trust = selfReported
	r := mustMap(t, coverage.Input{Inventory: processInventory(t), Sources: []coverage.Source{
		processSource("h2", lowered, started("h2", "/usr/bin/git")),
		processSource("h1", started("h1", "/usr/bin/git"),
			started("h1", "/usr/bin/curl"), started("h1", "/usr/bin/curl"), started("h1", "/bin/sh")),
		egressSource("e1", independent, 10*time.Second, conn("e1", "x.example", 443)),
	}})
	want := []string{
		"undeclared process /bin/sh: observed by h1: independent (unsigned descriptor), last heard 2026-10-05T11:59:50Z, heartbeat 300 s; 1 process",
		"undeclared process /usr/bin/curl: observed by h1: independent (unsigned descriptor), last heard 2026-10-05T11:59:50Z, " +
			"heartbeat 300 s; 2 processes; by h2: self_reported, last heard 2026-10-05T11:59:50Z, heartbeat 300 s; 1 process",
	}
	l := r.Lines()
	var rows []string
	for _, line := range l {
		if strings.HasPrefix(line, "undeclared process") {
			rows = append(rows, line)
		}
	}
	if joined(rows) != joined(want) {
		t.Errorf("rows:\n%s\nwant:\n%s\nall lines:\n%s", joined(rows), joined(want), joined(l))
	}
	if len(r.Undeclared) != 1 || r.Undeclared[0].Host != "x.example" {
		t.Errorf("undeclared hosts %+v, want x.example alone", r.Undeclared)
	}
	if got := coverage.ExitStatus(r, nil); got != coverage.ExitGaps {
		t.Errorf("exit %d, want %d", got, coverage.ExitGaps)
	}
}

// A process path declares its executable to every process source, as an
// egress path declares its host to every egress source; another kind's
// source and another tenant's record make no row.
func TestOnlyAProcessSourcesOwnProcessesAreUndeclared(t *testing.T) {
	other := started("h1", "/bin/sh")
	other.GetObservation().TenantId = "t2"
	r := mustMap(t, coverage.Input{Inventory: processInventory(t), Sources: []coverage.Source{
		liveSource(selfReported, started("s1", "/bin/sh")),
		processSource("h1", other),
		processSource("h3", started("h3", "/usr/bin/git")),
	}})
	if len(r.UndeclaredProcesses) != 0 || r.UndeclaredProcessesCut != 0 {
		t.Errorf("undeclared %+v, cut %d, want none", r.UndeclaredProcesses, r.UndeclaredProcessesCut)
	}
}

// Executables given in reverse order come out by their bytes, the first
// MaxUndeclared printed and the rest counted on one line, and a cut alone
// makes the exit 1.
func TestUndeclaredExecutablesAreSortedAndCut(t *testing.T) {
	for _, tc := range []struct{ executables, cut int }{{256, 0}, {257, 1}, {300, 44}} {
		records := []*observev1.Record{started("h1", "/usr/bin/git")}
		for i := tc.executables - 1; i >= 0; i-- {
			records = append(records, started("h1", fmt.Sprintf("/bin/x%03d", i)))
		}
		r := mustMap(t, coverage.Input{Inventory: processInventory(t),
			Sources: []coverage.Source{processSource("h1", records...)}})
		if len(r.UndeclaredProcesses) != coverage.MaxUndeclared || r.UndeclaredProcessesCut != tc.cut ||
			r.UndeclaredProcesses[0].Executable != "/bin/x000" || r.UndeclaredProcesses[255].Executable != "/bin/x255" {
			t.Fatalf("%d executables: %d rows, cut %d", tc.executables, len(r.UndeclaredProcesses), r.UndeclaredProcessesCut)
		}
		l := r.Lines()
		cutLine := fmt.Sprintf("undeclared process: %d more executables not printed", tc.cut)
		if has := l[len(l)-2] == cutLine; has != (tc.cut > 0) {
			t.Errorf("%d executables: line before the standing row %q", tc.executables, l[len(l)-2])
		}
		if got := coverage.ExitStatus(r, nil); got != coverage.ExitGaps {
			t.Errorf("%d executables: exit %d, want %d", tc.executables, got, coverage.ExitGaps)
		}
		want := coverage.ExitCovered
		if tc.cut > 0 {
			want = coverage.ExitGaps
		}
		r.UndeclaredProcesses = nil
		if got := coverage.ExitStatus(r, nil); got != want {
			t.Errorf("%d executables, rows dropped: exit %d, want %d", tc.executables, got, want)
		}
	}
}
