package findinglog

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// egressOf is withEgress(1, listed) with attributed counted and the first
// connection, if any, and the source edited.
func egressOf(attributed uint64, listed int, edit func(*findingv1alpha1.EgressOfRun)) *findingv1alpha1.Record {
	r := withEgress(1, listed)
	e := r.GetSuperviseReport().GetEgress()[0]
	e.Attributed = attributed
	if edit != nil {
		edit(e)
	}
	return r
}

// TestTheEgressOfAReportIsWhatSuperviseWrites: as many connections are
// listed as were attributed, up to six, each with a host and port the
// observation log takes, under a source id it takes; any other is refused on
// both sides.
func TestTheEgressOfAReportIsWhatSuperviseWrites(t *testing.T) {
	host := func(h string) func(*findingv1alpha1.EgressOfRun) {
		return func(e *findingv1alpha1.EgressOfRun) { e.Connections[0].Host = h }
	}
	source := func(id string) func(*findingv1alpha1.EgressOfRun) {
		return func(e *findingv1alpha1.EgressOfRun) { e.SourceId = id }
	}
	port := func(p uint32) func(*findingv1alpha1.EgressOfRun) {
		return func(e *findingv1alpha1.EgressOfRun) { e.Connections[0].Port = p }
	}
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("b", 61)
	for name, r := range map[string]*findingv1alpha1.Record{
		"none attributed":            egressOf(0, 0, nil),
		"three of three":             egressOf(3, 3, nil),
		"six of nine":                egressOf(9, 6, nil),
		"port 0, none logged":        egressOf(1, 1, port(0)),
		"port 65535":                 egressOf(1, 1, port(65535)),
		"the longest host":           egressOf(1, 1, host(longest)),
		"an address":                 egressOf(1, 1, host("10.0.0.5")),
		"the longest source id":      egressOf(1, 1, source(strings.Repeat("s", 128))),
		"every byte of a source id":  egressOf(1, 1, source("Az09._:-")),
		"the most counts, six shown": egressOf(^uint64(0), 6, nil),
	} {
		if _, err := marshalLine(r); err != nil {
			t.Errorf("%s: the writer refuses %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		r     *findingv1alpha1.Record
		field string
	}{
		"ten attributed, none listed": {egressOf(10, 0, nil), "egress.connections"},
		"ten attributed, two listed":  {egressOf(10, 2, nil), "egress.connections"},
		"two attributed, three shown": {egressOf(2, 3, nil), "egress.connections"},
		"none attributed, one shown":  {egressOf(0, 1, nil), "egress.connections"},
		"port 65536":                  {egressOf(1, 1, port(65536)), "egress.connections.port"},
		"a host past 253 bytes":       {egressOf(1, 1, host(longest+"b")), "egress.connections.host"},
		"a host in capitals":          {egressOf(1, 1, host("API.example.com")), "egress.connections.host"},
		"a host with an empty label":  {egressOf(1, 1, host("api..example.com")), "egress.connections.host"},
		"a host with a space":         {egressOf(1, 1, host("api example.com")), "egress.connections.host"},
		"a source id past 128 bytes":  {egressOf(1, 1, source(strings.Repeat("s", 129))), "egress.source_id"},
		"a source id with a space":    {egressOf(1, 1, source("egress proxy")), "egress.source_id"},
		"a source id with a slash":    {egressOf(1, 1, source("egress/proxy")), "egress.source_id"},
		"a source id with a bidi mark": {
			egressOf(1, 1, source("egress\u202eproxy")), "egress.source_id",
		},
	} {
		if _, err := marshalLine(c.r); err == nil || !strings.HasPrefix(err.Error(), c.field+":") {
			t.Errorf("%s: the writer: %v; want a refusal naming %s", name, err, c.field)
		}
		var fe fieldError
		if _, err := unmarshalLine(forge(t, c.r)); err == nil || (errors.As(err, &fe) && !strings.HasPrefix(err.Error(), c.field+":")) {
			t.Errorf("%s: the reader: %v; want a refusal naming %s", name, err, c.field)
		}
	}
}

// TestSevenListedIsPastTheBoundWhateverWasAttributed: a seventh connection
// is refused for the bound, not for the count, however many were attributed.
func TestSevenListedIsPastTheBoundWhateverWasAttributed(t *testing.T) {
	const want = "egress.connections: more than 6 listed"
	for _, attributed := range []uint64{7, 9, ^uint64(0)} {
		r := egressOf(attributed, 7, nil)
		if _, err := marshalLine(r); err == nil || err.Error() != want {
			t.Errorf("%d attributed, seven listed: the writer: %v, want %q", attributed, err, want)
		}
		if _, err := unmarshalLine(forge(t, r)); err == nil || err.Error() != want {
			t.Errorf("%d attributed, seven listed: the reader: %v, want %q", attributed, err, want)
		}
	}
}

// observationTakes reports whether the observation log takes a connection
// to host from the source named id.
func observationTakes(id, host string) bool {
	o := &observev1.Observation{
		SchemaVersion: "0.3", TenantId: "tenant-a", ProjectId: "project-a",
		Source: &observev1.SourceRef{SourceId: id, Kind: observe.KindEgressAccessLog, Trust: observev1.Trust_TRUST_INDEPENDENT,
			DescriptorSha256: strings.Repeat("0", 64)},
		EventTime: &timestamppb.Timestamp{Seconds: 1791108000}, ReceivedTime: &timestamppb.Timestamp{Seconds: 1791108300},
		Stage:       observev1.Stage_STAGE_INDIRECT,
		Subject:     &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_CONNECTION, Name: host},
		Correlation: &observev1.Correlation{Basis: observev1.Basis_BASIS_NONE},
		Connection:  &observev1.Connection{Port: 443, HttpStatus: 200, CallerBasis: observev1.CallerBasis_CALLER_BASIS_NONE},
	}
	o.ObservationId = observe.ConnectionID(o)
	_, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_Observation{Observation: o}})
	return err == nil
}

// TestTheLogTakesAHostAndSourceIDAsTheObservationLogDoes: this package
// reaches no observation code, so its bounds and its source id rule are
// pinned here to the observation log's, by the same answer on each value.
func TestTheLogTakesAHostAndSourceIDAsTheObservationLogDoes(t *testing.T) {
	if maxHostBytes != observe.MaxHostBytes {
		t.Errorf("maxHostBytes is %d, the observation log's %d", maxHostBytes, observe.MaxHostBytes)
	}
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("b", 61)
	for _, h := range []string{"api.example.com", longest, longest + "b", "API.example.com", "api..example.com", ".api", "10.0.0.5", "::1", "a b", "a_b"} {
		r := egressOf(1, 1, func(e *findingv1alpha1.EgressOfRun) { e.Connections[0].Host = h })
		_, err := marshalLine(r)
		if want := observationTakes("egress-proxy", h); (err == nil) != want {
			t.Errorf("host %q: this log takes it %v, the observation log %v", h, err == nil, want)
		}
	}
	for _, id := range []string{"egress-proxy", "Az09._:-", strings.Repeat("s", 128), strings.Repeat("s", 129), "a b", "a/b", "a\u202eb", "é"} {
		r := egressOf(1, 1, func(e *findingv1alpha1.EgressOfRun) { e.SourceId = id })
		_, err := marshalLine(r)
		if want := observationTakes(id, "api.example.com"); (err == nil) != want {
			t.Errorf("source id %q: this log takes it %v, the observation log %v", id, err == nil, want)
		}
	}
	if got := fmt.Sprint(maxPort); got != "65535" {
		t.Errorf("maxPort is %s", got)
	}
}
