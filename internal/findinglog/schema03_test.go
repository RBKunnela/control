package findinglog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// report02File is report.proto as a build that reads "0.2" declared it: no
// egress member, and so no import of the timestamp it alone carries.
func report02File(t *testing.T) *descriptorpb.FileDescriptorProto {
	t.Helper()
	report := protodesc.ToFileDescriptorProto(findingv1alpha1.File_guardana_control_finding_v1alpha1_report_proto)
	report.MessageType = dropMessage(dropMessage(report.MessageType, "EgressOfRun"), "AttributedConnection")
	dropFields(t, report.MessageType, "SuperviseReport", "egress")
	report.Dependency = slices.DeleteFunc(report.Dependency, func(d string) bool { return d == "google/protobuf/timestamp.proto" })
	return report
}

// egress03Record is a report of "0.3": sources02Record with one egress
// source that saw one connection of the run and listed it.
func egress03Record() *findingv1alpha1.SuperviseReport {
	r := sources02Record()
	r.SchemaVersion = "0.3"
	r.Egress = []*findingv1alpha1.EgressOfRun{
		{SourceId: "egress-proxy", Attributed: 1, OutsideWindow: 1, UnknownRun: 1, Connections: []*findingv1alpha1.AttributedConnection{
			{ObservationId: "obs-0123456789abcdef0123456789abcdef", Host: "api.example.com", Port: 443, EventTime: &timestamppb.Timestamp{Seconds: 1791108000, Nanos: 250000000}},
		}},
		{SourceId: "quiet-proxy"},
	}
	return r
}

// listing is n connections in order, the first two in one second, ordered
// by their nanoseconds against their ids.
func listing(n int) []*findingv1alpha1.AttributedConnection {
	var out []*findingv1alpha1.AttributedConnection
	for i := range n {
		out = append(out, &findingv1alpha1.AttributedConnection{ObservationId: fmt.Sprintf("obs-%032x", n-i), Host: "api.example.com", Port: 443,
			EventTime: &timestamppb.Timestamp{Seconds: 1791108000 + int64(max(i, 1)), Nanos: int32(i)}})
	}
	return out
}

// withEgress is egress03Record with n sources, each listing m connections.
func withEgress(n, m int) *findingv1alpha1.Record {
	return reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) {
		r.Egress = nil
		for i := range n {
			conns := listing(m)
			r.Egress = append(r.Egress, &findingv1alpha1.EgressOfRun{SourceId: fmt.Sprintf("egress-%d", i), Attributed: uint64(len(conns)), Connections: conns})
		}
	}))
}

// TestTheEgressOfAReportIsBoundAndOrdered: a report lists at most four
// egress sources, each once, and each at most six connections in order of
// event time, then id, each once; any other is refused on both sides, and
// two at one time in order of id are not.
func TestTheEgressOfAReportIsBoundAndOrdered(t *testing.T) {
	if MaxEgressSources != 4 || MaxListedConnections != 6 {
		t.Fatalf("bounds %d and %d", MaxEgressSources, MaxListedConnections)
	}
	if _, err := marshalLine(withEgress(4, 6)); err != nil {
		t.Fatalf("four sources of six connections: %v", err)
	}
	sameTime := withEgress(1, 2)
	c := sameTime.GetSuperviseReport().GetEgress()[0].GetConnections()
	c[1].EventTime, c[0].ObservationId, c[1].ObservationId = c[0].EventTime, c[1].ObservationId, c[0].ObservationId
	if _, err := marshalLine(sameTime); err != nil {
		t.Fatalf("two connections at one time in order of id: %v", err)
	}
	edit := func(f func(e []*findingv1alpha1.EgressOfRun)) *findingv1alpha1.Record {
		r := withEgress(2, 3)
		f(r.GetSuperviseReport().GetEgress())
		return r
	}
	for name, c := range map[string]struct {
		r     *findingv1alpha1.Record
		field string
	}{
		"five sources":         {withEgress(5, 0), "egress"},
		"seven connections":    {withEgress(1, 7), "egress.connections"},
		"a source named twice": {edit(func(e []*findingv1alpha1.EgressOfRun) { e[1].SourceId = e[0].SourceId }), "egress.source_id"},
		"later before earlier": {edit(func(e []*findingv1alpha1.EgressOfRun) {
			e[0].Connections[1], e[0].Connections[2] = e[0].Connections[2], e[0].Connections[1]
		}), "egress.connections"},
		"in one second, nanoseconds reversed": {edit(func(e []*findingv1alpha1.EgressOfRun) {
			e[0].Connections[0].EventTime.Nanos, e[0].Connections[1].EventTime.Nanos = 2, 1
		}), "egress.connections"},
		"at one time, ids reversed": {edit(func(e []*findingv1alpha1.EgressOfRun) {
			e[0].Connections[1].EventTime = e[0].Connections[0].EventTime
		}), "egress.connections"},
		"one connection twice": {edit(func(e []*findingv1alpha1.EgressOfRun) { e[1].Connections[1] = e[1].Connections[0] }), "egress.connections"},
	} {
		if _, err := marshalLine(c.r); err == nil || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the writer: %v; want a refusal naming %s", name, err, c.field)
		}
		var fe fieldError
		if _, err := unmarshalLine(forge(t, c.r)); !errors.As(err, &fe) || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the reader: %v; want a refusal naming %s", name, err, c.field)
		}
	}
}

// TestAReportOfEgressIsSchema03: a report naming what an egress source saw
// of its run is "0.3", round-trips, and is refused on both sides at any other
// version, as is a "0.3" report or finding with no member of "0.3".
func TestAReportOfEgressIsSchema03(t *testing.T) {
	r := reportRecord(egress03Record())
	back, err := unmarshalLine([]byte(line(t, r)))
	if err != nil || !proto.Equal(back, r) {
		t.Fatalf("the 0.3 report reads back as %v, %v", back, err)
	}
	tree := changeReport(report02Record(), func(r *findingv1alpha1.SuperviseReport) {
		r.SchemaVersion, r.Egress = "0.3", egress03Record().Egress
	})
	if _, err := unmarshalLine([]byte(line(t, reportRecord(tree)))); err != nil {
		t.Fatalf("a 0.3 report of a tree: %v", err)
	}
	cases := map[string]struct {
		r     *findingv1alpha1.Record
		field string
	}{
		"a 0.2 report with egress": {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) { r.SchemaVersion = "0.2" })), "egress"},
		"a 0.1 report with egress alone": {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) {
			r.SchemaVersion, r.SourcesInDoubt = "0.1", nil
		})), "egress"},
		"a 0.3 report with none":    {reportRecord(changeReport(sources02Record(), func(r *findingv1alpha1.SuperviseReport) { r.SchemaVersion = "0.3" })), "schema_version"},
		"a 0.3 bare report":         {reportRecord(changeReport(report(), func(r *findingv1alpha1.SuperviseReport) { r.SchemaVersion = "0.3" })), "schema_version"},
		"a 0.3 cut":                 {findingRecord(change02(func(f *findingv1alpha1.FindingRecord) { f.SchemaVersion, f.RefsLeftOut = "0.3", 1 })), "schema_version"},
		"a 0.4 report":              {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) { r.SchemaVersion = "0.4" })), "schema_version"},
		"a source of no id":         {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) { r.Egress[1].SourceId = "" })), "egress.source_id"},
		"fewer counted than listed": {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) { r.Egress[0].Attributed = 0 })), "egress.connections"},
		"an id of another form": {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) {
			r.Egress[0].Connections[0].ObservationId = "obs-1"
		})), "egress.connections.observation_id"},
		"a connection of no host": {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) { r.Egress[0].Connections[0].Host = "" })), "egress.connections.host"},
		"a connection of no time": {reportRecord(changeReport(egress03Record(), func(r *findingv1alpha1.SuperviseReport) {
			r.Egress[0].Connections[0].EventTime = nil
		})), "egress.connections.event_time"},
	}
	for name, c := range cases {
		if _, err := marshalLine(c.r); err == nil || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the writer: %v; want a refusal naming %s", name, err, c.field)
		}
		var fe fieldError
		if _, err := unmarshalLine(forge(t, c.r)); !errors.As(err, &fe) || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the reader: %v; want a refusal naming %s", name, err, c.field)
		}
	}
}

// TestAStrictDecoderOfSchema02RefusesEgress: the strict decoder of a build
// that reads "0.2" refuses a report naming egress and still decodes every
// "0.2" report, so such a build never takes a "0.3" report for one that saw
// no connection.
func TestAStrictDecoderOfSchema02RefusesEgress(t *testing.T) {
	fd, err := protodesc.NewFile(report02File(t), &protoregistry.Files{})
	mustDo(t, err)
	read := func(line string) error {
		m := dynamicpb.NewMessage(fd.Messages().ByName("SuperviseReport"))
		inner := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), `{"superviseReport":`), "}")
		return (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal([]byte(inner), m)
	}
	for _, l := range []string{report02, sources02} {
		if err := read(l); err != nil {
			t.Fatalf("the 0.2 decoder refuses %s: %v", l, err)
		}
	}
	if err := read(line(t, reportRecord(egress03Record()))); err == nil || !strings.Contains(err.Error(), `unknown field "egress"`) {
		t.Errorf("the 0.2 decoder on a 0.3 report: %v; want it to refuse egress", err)
	}
}
