package proclog_test

import (
	"slices"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

func TestHostFixture(t *testing.T) {
	b := importBytes(t, readTestdata(t, "host.jsonl"), host(t))
	var got []proc
	for _, o := range b.Observations {
		got = append(got, procOf(o))
	}
	want := []proc{
		{exe: "/usr/bin/git", user: "agent", pid: 4211, ppid: 4100, at: "2026-10-04T10:00:00.25Z"},
		{exe: "/usr/bin/ssh", user: "1000", pid: 4212, ppid: 4211, at: "2026-10-04T10:00:01Z"},
		{exe: "/usr/local/bin/python3.12", pid: 4213, at: "2026-10-04T10:00:02.5Z"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("processes\n got %+v\nwant %+v", got, want)
	}
	if c := b.Report.GetCounts(); c.GetStringsDropped() != 0 || c.GetRefused() != 0 {
		t.Fatalf("counts %v, want nothing dropped or refused", c)
	}
	for i, o := range b.Observations {
		checkHostObservation(t, i, o)
	}
}

// checkHostObservation holds one observation of the host fixture to what
// every process from that source carries.
func checkHostObservation(t *testing.T, i int, o *observev1.Observation) {
	t.Helper()
	switch {
	case o.GetSchemaVersion() != observe.SchemaVersion04:
		t.Fatalf("observation %d: schema %q", i, o.GetSchemaVersion())
	case o.GetSubject().GetKind() != observev1.SubjectKind_SUBJECT_KIND_PROCESS:
		t.Fatalf("observation %d: subject %v", i, o.GetSubject().GetKind())
	case o.GetStage() != observev1.Stage_STAGE_INDIRECT:
		t.Fatalf("observation %d: stage %v", i, o.GetStage())
	case o.GetCorrelation().GetBasis() != observev1.Basis_BASIS_NONE || o.GetCorrelation().GetRunId() != "":
		t.Fatalf("observation %d: correlation %v", i, o.GetCorrelation())
	case !hostSource(o.GetSource()):
		t.Fatalf("observation %d: source %v", i, o.GetSource())
	case o.GetTenantId() != "tenant-a" || o.GetProjectId() != "project-a":
		t.Fatalf("observation %d: scope %q/%q", i, o.GetTenantId(), o.GetProjectId())
	case !o.GetReceivedTime().AsTime().Equal(received):
		t.Fatalf("observation %d: received %v", i, o.GetReceivedTime().AsTime())
	}
}

// hostSource reports the source every process of the host fixture names.
func hostSource(src *observev1.SourceRef) bool {
	return src.GetKind() == observe.KindHostProcessEvents && src.GetSourceId() == "host-processes" &&
		src.GetTrust() == observev1.Trust_TRUST_INDEPENDENT && src.GetDescriptorSha256() == descSHA
}

func TestEpochFixture(t *testing.T) {
	b := importBytes(t, readTestdata(t, "epoch.jsonl"), loadDescriptor(t, "epoch.descriptor.json"))
	if got := only(t, b); got != (proc{exe: "/bin/sh", at: "2026-10-04T10:00:00.25Z"}) {
		t.Fatalf("process %+v", got)
	}
}

// The report is 0.4, as every record naming this kind is, spans the event
// times it observed, and casts no doubt on a run, since a process names none.
func TestTheReport(t *testing.T) {
	in := procLine("time", `"2026-10-04T10:00:03Z"`) + procLine("time", `"2026-10-04T09:59:58Z"`) +
		procLine("exe", `"relative"`) + procLine("time", `"2026-10-04T10:00:01Z"`)
	r := importBytes(t, []byte(in), host(t)).Report
	switch {
	case r.GetSchemaVersion() != observe.SchemaVersion04:
		t.Fatalf("schema %q", r.GetSchemaVersion())
	case r.GetEarliestEventTime().AsTime().Format("15:04:05") != "09:59:58" ||
		r.GetLatestEventTime().AsTime().Format("15:04:05") != "10:00:03":
		t.Fatalf("span %v to %v", r.GetEarliestEventTime().AsTime(), r.GetLatestEventTime().AsTime())
	case r.GetEveryRunDoubted() || len(r.GetDoubtedRunIds()) != 0:
		t.Fatalf("a run in doubt: every %v, ids %v", r.GetEveryRunDoubted(), r.GetDoubtedRunIds())
	case r.GetInputBytes() != uint64(len(in)):
		t.Fatalf("input_bytes %d, want %d", r.GetInputBytes(), len(in))
	case r.GetSource().GetKind() != observe.KindHostProcessEvents:
		t.Fatalf("source %v", r.GetSource())
	}
	empty := importBytes(t, nil, host(t)).Report
	if empty.GetEarliestEventTime() != nil || empty.GetLatestEventTime() != nil {
		t.Fatalf("an empty input spans %v to %v", empty.GetEarliestEventTime(), empty.GetLatestEventTime())
	}
}
