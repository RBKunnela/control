package observe_test

import (
	"bytes"
	"math"
	"path"
	"strings"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	processDescriptorSHA256 = "876cf3d532d0e6a9ef66f5f71b95cacbab22a7e89502c91f54de8d70650e609a"
	processID               = "obs-f864acf757aea5d8ff3f9e52aebc5425"
)

func processSource() *observev1.SourceRef {
	return &observev1.SourceRef{
		SourceId:         "host-audit",
		DescriptorSha256: processDescriptorSHA256,
		Trust:            observev1.Trust_TRUST_INDEPENDENT,
		Kind:             observe.KindHostProcessEvents,
	}
}

// fixtureProcess is the line of process.jsonl, written out by hand.
func fixtureProcess() *observev1.Observation {
	return &observev1.Observation{
		SchemaVersion: "0.4",
		ObservationId: processID,
		TenantId:      "tenant-a",
		ProjectId:     "project-a",
		Source:        processSource(),
		EventTime:     ts("2026-10-04T10:00:00.250Z"),
		ReceivedTime:  ts("2026-10-04T10:05:00Z"),
		Stage:         observev1.Stage_STAGE_INDIRECT,
		Subject:       &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_PROCESS, Name: "/usr/bin/curl"},
		Correlation:   &observev1.Correlation{Basis: observev1.Basis_BASIS_NONE},
		Process:       &observev1.Process{Pid: 4242, Ppid: 4100, User: "agent"},
	}
}

func TestTheProcessLineRoundTrips(t *testing.T) {
	line := readTestdata(t, "process.jsonl")
	if bytes.Count(line, []byte("\n")) != 1 || !bytes.HasSuffix(line, []byte("\n")) {
		t.Fatalf("process.jsonl is not one line")
	}
	want := obsRecord(fixtureProcess())
	got, err := observe.UnmarshalLine(line)
	if err != nil {
		t.Fatalf("UnmarshalLine: %v", err)
	}
	if !proto.Equal(got, want) {
		t.Fatalf("the line reads as %v\nwant %v", got, want)
	}
	out, err := observe.MarshalLine(want)
	if err != nil {
		t.Fatalf("MarshalLine: %v", err)
	}
	if !bytes.Equal(out, line) {
		t.Fatalf("the process writes as\n%s\nwant\n%s", out, line)
	}
	if err := observe.CheckLineForm(out); err != nil {
		t.Fatalf("the line is not in the writer's form: %v", err)
	}
	if got := observe.DescriptorSHA256(readTestdata(t, "descriptor-process.json")); got != processDescriptorSHA256 {
		t.Errorf("SHA-256 of descriptor-process.json = %s, want %s", got, processDescriptorSHA256)
	}
}

type processKey struct {
	tenant, project, source string
	seconds                 int64
	nanos                   int32
	pid, ppid               uint32
	executable, user        string
}

func (k processKey) observation() *observev1.Observation {
	return &observev1.Observation{
		TenantId:  k.tenant,
		ProjectId: k.project,
		Source:    &observev1.SourceRef{SourceId: k.source},
		EventTime: &timestamppb.Timestamp{Seconds: k.seconds, Nanos: k.nanos},
		Subject:   &observev1.Subject{Name: k.executable},
		Process:   &observev1.Process{Pid: k.pid, Ppid: k.ppid, User: k.user},
	}
}

// The expected ids were computed outside Go: SHA-256 over the domain
// "observation-id:process:1" and the nine fields in the order of the key,
// numbers in decimal, each preceded by its length as eight big-endian bytes,
// cut to 16 bytes.
func TestProcessIDIsPinned(t *testing.T) {
	cases := []struct {
		key  processKey
		want string
	}{
		{processKey{"tenant-a", "project-a", "host-audit", 1791108000, 250000000, 4242, 4100, "/usr/bin/curl", "agent"}, processID},
		{processKey{}, "obs-2831c14868026cd244e0d2fcc719bcf9"},
		{processKey{"t", "p", "s", -1, 999999999, math.MaxUint32, 1, "/x", "u"}, "obs-5e55873f69f0bf3037abc6ea8e2a8576"},
		{processKey{tenant: "ab", project: "c", source: "s", executable: "/x"}, "obs-278b0c7fc3a83a210bdb513edb2c6cfc"},
		{processKey{tenant: "a", project: "bc", source: "s", executable: "/x"}, "obs-0b47ca8bc92d3ef30a29719c481760d1"},
		{processKey{tenant: "t", project: "p", source: "s", seconds: 12, nanos: 3, executable: "/x"}, "obs-2288addc5c0ea0f761af0f9eb0c6f1fd"},
		{processKey{tenant: "t", project: "p", source: "s", seconds: 1, nanos: 23, executable: "/x"}, "obs-5a42a85765819b26096de6e5464cdee8"},
		{processKey{tenant: "t", project: "p", source: "s", pid: 1, ppid: 2, executable: "/x"}, "obs-c088ee7a41d5e65079b275f6068437b7"},
		{processKey{tenant: "t", project: "p", source: "s", pid: 2, ppid: 1, executable: "/x"}, "obs-a0218f2b2a34ed8c8a35877760a6dff9"},
		{processKey{tenant: "t", project: "p", source: "s", executable: "/ab", user: "c"}, "obs-29cba8fd571fe46ec4d3650e5c0c2f84"},
		{processKey{tenant: "t", project: "p", source: "s", executable: "/a", user: "bc"}, "obs-1ef771f6bcd2e37cbc3222b869d71438"},
	}
	for _, c := range cases {
		if got := observe.ProcessID(c.key.observation()); got != c.want {
			t.Errorf("ProcessID(%+v) = %s, want %s", c.key, got, c.want)
		}
	}
	if got := observe.ProcessID(fixtureProcess()); got != processID {
		t.Errorf("ProcessID(fixture) = %s, want %s", got, processID)
	}
}

// Every field of the key moves the id, and nothing else the codec lets vary
// does.
func TestProcessIDSeesEveryKeyField(t *testing.T) {
	edits := map[string]func(o *observev1.Observation){
		"tenant_id":          func(o *observev1.Observation) { o.TenantId = "tenant-b" },
		"project_id":         func(o *observev1.Observation) { o.ProjectId = "project-b" },
		"source.source_id":   func(o *observev1.Observation) { o.Source.SourceId = "other-host" },
		"event_time.seconds": func(o *observev1.Observation) { o.EventTime.Seconds++ },
		"event_time.nanos":   func(o *observev1.Observation) { o.EventTime.Nanos++ },
		"process.pid":        func(o *observev1.Observation) { o.Process.Pid++ },
		"process.ppid":       func(o *observev1.Observation) { o.Process.Ppid++ },
		"subject.name":       func(o *observev1.Observation) { o.Subject.Name = "/usr/bin/wget" },
		"process.user":       func(o *observev1.Observation) { o.Process.User = "root" },
		"no user":            func(o *observev1.Observation) { o.Process.User = "" },
	}
	for name, edit := range edits {
		o := fixtureProcess()
		edit(o)
		if observe.ProcessID(o) == processID {
			t.Errorf("changing %s leaves the id unchanged", name)
		}
		checkBothWays(t, name+" changed, id kept", obsRecord(o), "observation_id")
		o.ObservationId = observe.ProcessID(o)
		checkBothWays(t, name+" changed, id derived again", obsRecord(o), "")
	}
	other := fixtureProcess()
	other.ReceivedTime = ts("2027-01-01T00:00:00Z")
	other.Source.DescriptorSha256 = strings.Repeat("f", 64)
	other.Source.Trust = observev1.Trust_TRUST_PLATFORM
	if observe.ProcessID(other) != processID {
		t.Error("the receipt, the descriptor digest or the trust moves a process's id")
	}
	checkBothWays(t, "receipt, digest and trust changed", obsRecord(other), "")
	conn := fixtureProcess()
	conn.Connection = &observev1.Connection{}
	if observe.ProcessID(conn) != processID || observe.ConnectionID(fixtureProcess()) == processID {
		t.Error("a process's id is a connection's")
	}
}

func TestTheCodecChecksAProcess(t *testing.T) {
	for _, c := range []recordCase{
		{"the fixture", func(*observev1.Observation) {}, ""},
		{"a trace id", func(o *observev1.Observation) { o.Correlation.TraceId = fixtureTraceID }, "correlation: a process names no trace"},
		{"a span id", func(o *observev1.Observation) { o.Correlation.SpanId = fixtureSpanID }, "correlation: a process names no trace"},
		{"a parent span id", func(o *observev1.Observation) { o.Correlation.ParentSpanId = fixtureParentSpanID }, "correlation: a process names no trace"},
		{"a run id", func(o *observev1.Observation) { o.Correlation.RunId = fixtureRunID }, "correlation: a process names no trace"},
		{"a run claimed", func(o *observev1.Observation) {
			o.Correlation.Basis, o.Correlation.RunId = observev1.Basis_BASIS_CLAIMED, fixtureRunID
		}, "correlation: a process names no trace"},
		{"basis claimed", func(o *observev1.Observation) { o.Correlation.Basis = observev1.Basis_BASIS_CLAIMED }, "correlation.basis: BASIS_CLAIMED on a process"},
		{"basis bound", func(o *observev1.Observation) { o.Correlation.Basis = observev1.Basis_BASIS_BOUND }, "correlation.basis"},
		{"basis unspecified", func(o *observev1.Observation) { o.Correlation.Basis = 0 }, "correlation.basis"},
		{"no correlation", func(o *observev1.Observation) { o.Correlation = nil }, "correlation.basis"},
		{"stage started", func(o *observev1.Observation) { o.Stage = observev1.Stage_STAGE_STARTED }, "stage: STAGE_STARTED on a process"},
		{"stage unspecified", func(o *observev1.Observation) { o.Stage = 0 }, "stage"},
		{"no event time", func(o *observev1.Observation) { o.EventTime = nil }, "event_time: required on a process"},
		{"no process", func(o *observev1.Observation) { o.Process = nil }, "process: required for a subject of kind SUBJECT_KIND_PROCESS"},
		{"no process at 0.3", func(o *observev1.Observation) {
			o.SchemaVersion, o.Process = "0.3", nil
		}, `source.kind: not a member of schema "0.3"`},
		{"an empty process", func(o *observev1.Observation) { o.Process = &observev1.Process{} }, ""},
		{"a connection besides", func(o *observev1.Observation) { o.Connection = &observev1.Connection{Port: 443} }, "connection: set on a subject of kind SUBJECT_KIND_PROCESS"},
		{"the id of a connection", func(o *observev1.Observation) { o.ObservationId = observe.ConnectionID(o) }, "observation_id"},
		{"the id of a span", func(o *observev1.Observation) {
			o.ObservationId = observe.ObservationID("tenant-a", "project-a", "host-audit", "", "")
		}, "observation_id"},
		{"an operation", func(o *observev1.Observation) { o.Subject.Operation = "exec" }, "subject.operation: set on a process"},
		{"a provider", func(o *observev1.Observation) { o.Subject.Provider = "p" }, "subject.provider: set on a process"},
		{"a server address", func(o *observev1.Observation) { o.Subject.ServerAddress = "x.example" }, "subject.server_address: set on a process"},
		{"an outcome", func(o *observev1.Observation) { o.Outcome = &observev1.Outcome{} }, "outcome: set on a process"},
		{"a convention", func(o *observev1.Observation) { o.Source.Convention = &observev1.Convention{} }, "source.convention: set on a process"},
		{"content dropped", func(o *observev1.Observation) { o.ContentAttributesDropped = 1 }, "content_attributes_dropped: set on a process"},
		{"no user", func(o *observev1.Observation) { o.Process.User = "" }, ""},
		{"a user of digits", func(o *observev1.Observation) { o.Process.User = "1000" }, ""},
		{"a user with a bidi override", func(o *observev1.Observation) { o.Process.User = "root\u202e" }, "process.user: not an account's"},
		{"a user with a newline", func(o *observev1.Observation) { o.Process.User = "a\nb" }, "process.user: not an account's"},
		{"a user of whitespace", func(o *observev1.Observation) { o.Process.User = " " }, "process.user: not an account's"},
		{"a user ending in a braille blank", func(o *observev1.Observation) { o.Process.User = "root\u2800" }, "process.user: not an account's"},
		{"a user holding a variation selector", func(o *observev1.Observation) { o.Process.User = "root\ufe0f" }, "process.user: not an account's"},
		{"a user holding a combining grapheme joiner", func(o *observev1.Observation) { o.Process.User = "ro\u034fot" }, "process.user: not an account's"},
		{"a user of a null notehead", func(o *observev1.Observation) { o.Process.User = "\U0001d159" }, "process.user: not an account's"},
		{"a user ending in a half fill space", func(o *observev1.Observation) { o.Process.User = "root\u303f" }, "process.user: not an account's"},
		{"a user ending in a Khitan filler", func(o *observev1.Observation) { o.Process.User = "root\U00016fe4" }, "process.user: not an account's"},
		{"a user holding =", func(o *observev1.Observation) { o.Process.User = "--token=sk-X" }, "process.user: not an account's"},
		{"a user at the user bound", func(o *observev1.Observation) { o.Process.User = strings.Repeat("a", observe.MaxUserBytes) }, ""},
		{"a user past the user bound", func(o *observev1.Observation) { o.Process.User = strings.Repeat("a", observe.MaxUserBytes+1) }, "process.user: not an account's"},
	} {
		o := fixtureProcess()
		c.edit(o)
		if c.member == "" || !strings.Contains(c.member, "observation_id") {
			o.ObservationId = observe.ProcessID(o)
		}
		checkBothWays(t, c.name, obsRecord(o), c.member)
	}
}

// executableCases are the subject names the codec takes for a process, and
// those it refuses.
var executableCases = map[string]bool{
	"/usr/bin/curl":     true,
	"/x":                true,
	"/opt/My Tools/run": true,
	"/usr/bin/..x":      true,
	"/usr/bin/x..":      true,
	"/.hidden/x":        true,
	"/" + strings.Repeat("a", observe.MaxExecutableBytes-1):            true,
	"/" + strings.Repeat("a", observe.MaxExecutableBytes):              false,
	"/opt/" + strings.Repeat("a", 251) + "/x":                          true,
	"/" + strings.Repeat(`"\`, (observe.MaxExecutableBytes-2)/2) + "x": true,
	"/tmp/a b":               true,
	"/tmp/x\u0301":           true,
	"/tmp/caf\u00e9":         true,
	"/tmp/   ":               false,
	"/tmp/ ":                 false,
	"/usr/bin/curl ":         false,
	"/usr/bin/ curl":         false,
	"/usr/ /curl":            false,
	"/tmp/\u00a0x":           false,
	"/tmp/x\u3000":           false,
	"/tmp/\u0301":            false,
	"/tmp/\u0301x":           false,
	"/tmp/\u20dd":            false,
	"/tmp/\u200b":            false,
	"/usr/bin/\u3164":        false,
	"/usr/bin/\u2800":        false,
	"/usr/bin/\u115f":        false,
	"/usr/bin/\u1160":        false,
	"/usr/bin/\uffa0":        false,
	"/usr/bin/\u3164\u2800":  false,
	"/usr/bin/\u2800x":       false,
	"/usr/bin/x\u2800":       false,
	"/usr/bin/x\u2800y":      false,
	"/usr/bin/gi\u034ft":     false,
	"/usr/bin/gi\ufe0ft":     false,
	"/usr/bin/gi\U000e0100t": false,
	"/usr/bin/gi\u17b4t":     false,
	"/usr/bin/gi\u180bt":     false,
	"/usr/bin/gi\u303ft":     false,
	"/usr/bin/gi\U00016fe4t": false,
	"/usr/bin/gi\U0001d159t": false,
	"/usr/bin/git\u303f":     false,
	"/usr/bin/x\u00a0y":      true,
	"/usr/bin/x\u3000y":      true,
	"/usr/bin/git\ufe0f":     false,
	"/usr/bin/git\u034f":     false,
	"/usr/bin/\u034fgit":     false,
	"/usr/bin/git\U000e0100": false,
	"/usr/bin/git\u180b":     false,
	"/usr/bin/git\u17b4":     false,
	"/usr/bin/\u17b4git":     false,
	"/usr/bin/git\u0301":     true,
	"/tmp/\u0903x":           false,
	"/tmp/x\u0903":           true,
	"/Applications/Some App.app/Contents/MacOS/Some App": true,
	"":                    false,
	"/":                   false,
	"//":                  false,
	"curl":                false,
	"usr/bin/curl":        false,
	"./curl":              false,
	"/usr/bin/":           false,
	"/usr//bin/curl":      false,
	"//usr/bin/curl":      false,
	"/usr/./bin/curl":     false,
	"/usr/bin/.":          false,
	"/usr/../bin/curl":    false,
	"/usr/bin/..":         false,
	"/..":                 false,
	"/.":                  false,
	"/usr/bin/cu\nrl":     false,
	"/usr/bin/cu\u202erl": false,
	"/usr/bin/\x00":       false,
	" /usr/bin/curl":      false,
	"C:\\Windows\\cmd":    false,
}

func TestTheCodecChecksAProcesssExecutable(t *testing.T) {
	for name, ok := range executableCases {
		o := fixtureProcess()
		o.Subject.Name = name
		o.ObservationId = observe.ProcessID(o)
		member := "subject.name: "
		if ok {
			member = ""
		}
		checkBothWays(t, "executable "+strings.ToValidUTF8(name, "?"), obsRecord(o), member)
		if got := observe.ValidExecutable(name); got != ok {
			t.Errorf("ValidExecutable(%q) = %v, want %v", name, got, ok)
		}
	}
}

// ValidExecutable is path.Clean's fixed points that are absolute and not the
// root, over every string of up to six bytes of '/', '.' and 'a'.
func TestValidExecutableIsACleanAbsolutePath(t *testing.T) {
	var walk func(prefix string, n int)
	walk = func(prefix string, n int) {
		if prefix != "" {
			want := path.IsAbs(prefix) && path.Clean(prefix) == prefix && prefix != "/"
			if got := observe.ValidExecutable(prefix); got != want {
				t.Errorf("ValidExecutable(%q) = %v, path.Clean says %v", prefix, got, want)
			}
		}
		if n == 0 {
			return
		}
		for _, b := range []string{"/", ".", "a"} {
			walk(prefix+b, n-1)
		}
	}
	walk("", 6)
}

// A process member is the process subject's alone, and a process subject
// comes from a process source alone.
func TestAProcessOnlyOnAProcess(t *testing.T) {
	for _, kind := range []observev1.SubjectKind{
		observev1.SubjectKind_SUBJECT_KIND_TOOL, observev1.SubjectKind_SUBJECT_KIND_MODEL,
		observev1.SubjectKind_SUBJECT_KIND_AGENT, 0, 99,
	} {
		o := fixtureObservation()
		o.SchemaVersion = "0.4"
		o.Subject.Kind = kind
		o.Process = &observev1.Process{Pid: 1}
		checkBothWays(t, "a process on "+kind.String(), obsRecord(o), "process: set on a subject of kind "+kind.String())
	}
	conn := fixtureConnection()
	conn.SchemaVersion, conn.Process = "0.4", &observev1.Process{Pid: 1}
	checkBothWays(t, "a process on a connection", obsRecord(conn), "process: set on a subject of kind SUBJECT_KIND_CONNECTION")
	for name, c := range map[string]struct {
		edit func(o *observev1.Observation)
		want string
	}{
		"a process's line as a tool": {func(o *observev1.Observation) { o.Subject.Kind = observev1.SubjectKind_SUBJECT_KIND_TOOL },
			`source.kind: a subject of kind SUBJECT_KIND_TOOL from a source of kind "host-process-events"`},
		"a process's line as a connection": {func(o *observev1.Observation) { o.Subject.Kind = observev1.SubjectKind_SUBJECT_KIND_CONNECTION },
			`source.kind: a subject of kind SUBJECT_KIND_CONNECTION from a source of kind "host-process-events"`},
		"a process from an egress source": {func(o *observev1.Observation) { o.Source.Kind = observe.KindEgressAccessLog },
			`source.kind: a subject of kind SUBJECT_KIND_PROCESS from a source of kind "egress-access-log"`},
		"a process from a span source": {func(o *observev1.Observation) { o.Source.Kind, o.Source.Trust = "", observev1.Trust_TRUST_PLATFORM },
			`source.kind: a subject of kind SUBJECT_KIND_PROCESS from a source of kind "otel-genai-traces"`},
	} {
		o := fixtureProcess()
		c.edit(o)
		checkBothWays(t, name, obsRecord(o), c.want)
	}
	fromProcess := fixtureConnection()
	fromProcess.SchemaVersion, fromProcess.Source.Kind = "0.4", observe.KindHostProcessEvents
	checkBothWays(t, "a connection from a process source", obsRecord(fromProcess),
		`source.kind: a subject of kind SUBJECT_KIND_CONNECTION from a source of kind "host-process-events"`)
}

// TestARecordIsSchema04ExactlyWhenItCarriesAProcess, in both directions.
func TestARecordIsSchema04ExactlyWhenItCarriesAProcess(t *testing.T) {
	process := func(version string) *observev1.Record {
		o := fixtureProcess()
		o.SchemaVersion = version
		return obsRecord(o)
	}
	conn := func(version string) *observev1.Record {
		o := fixtureConnection()
		o.SchemaVersion = version
		return obsRecord(o)
	}
	tool := func(version string) *observev1.Record {
		o := fixtureObservation()
		o.SchemaVersion = version
		return obsRecord(o)
	}
	report := func(version string) *observev1.Record {
		r := fixtureRefusals()
		r.SchemaVersion, r.Source, r.EveryRunDoubted = version, processSource(), false
		return reportRecord(r)
	}
	for name, c := range map[string]struct {
		r      *observev1.Record
		member string
	}{
		"a process at 0.4":                 {process("0.4"), ""},
		"a process at 0.3":                 {process("0.3"), `process: not a member of schema "0.3"`},
		"a process at 0.2":                 {process("0.2"), `process: not a member of schema "0.2"`},
		"a process at 0.1":                 {process("0.1"), `process: not a member of schema "0.1"`},
		"a process at 0.5":                 {process("0.5"), `schema_version: "0.5" on a record with no member of "0.5"`},
		"a process at 0.6":                 {process("0.6"), "minor"},
		"a connection at 0.4":              {conn("0.4"), `schema_version: "0.4" on a record with no member of "0.4"`},
		"a tool at 0.4":                    {tool("0.4"), `schema_version: "0.4" on a record with no member of "0.4"`},
		"a process source's report at 0.4": {report("0.4"), ""},
		"a process source's report at 0.3": {report("0.3"), `source.kind: not a member of schema "0.3"`},
		"a process source's report at 0.2": {report("0.2"), `source.kind: not a member of schema "0.2"`},
		"a process source's report at 0.5": {report("0.5"), `schema_version: "0.5" on a record with no member of "0.5"`},
		"a process source's report at 0.6": {report("0.6"), "minor"},
		"an egress source's report at 0.4": {func() *observev1.Record {
			r := fixtureRefusals()
			r.SchemaVersion = "0.4"
			return reportRecord(r)
		}(), `schema_version: "0.4" on a record with no member of "0.4"`},
	} {
		checkBothWays(t, name, c.r, c.member)
	}
}
