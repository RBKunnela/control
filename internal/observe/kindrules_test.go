package observe_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
)

// A version is readable exactly when its family writes it, so no version is
// read without the member gate that names what it may carry.
func TestEveryReadableVersionIsOneItsFamilyWrites(t *testing.T) {
	if got, want := observe.RecordSchemas(), []string{"0.1", "0.2", "0.3", "0.4", "0.5"}; !slices.Equal(got, want) {
		t.Errorf("record schemas %q, want %q", got, want)
	}
	if got, want := observe.DescriptorSchemas(), []string{"0.1", "0.2", "0.3"}; !slices.Equal(got, want) {
		t.Errorf("descriptor schemas %q, want %q", got, want)
	}
	for minor := range 12 {
		v := fmt.Sprintf("0.%d", minor)
		if read, written := observe.CheckVersion(v) == nil, slices.Contains(observe.RecordSchemas(), v); read != written {
			t.Errorf("record %s: read %v, written %v", v, read, written)
		}
		_, err := observe.ReadNeutral([]byte(`{"schema_version":"` + v + `"}`))
		if read, known := !errors.Is(err, observe.ErrVersion), slices.Contains(observe.DescriptorSchemas(), v); read != known {
			t.Errorf("descriptor %s: read %v, a schema of the family %v (%v)", v, read, known, err)
		}
	}
}

// A record claims the independent trust only its kind's row allows.
func TestARecordClaimsOnlyTheTrustItsKindAllows(t *testing.T) {
	independent := observev1.Trust_TRUST_INDEPENDENT
	span := fixtureObservation()
	span.Source.Trust = independent
	checkBothWays(t, "an independent span", obsRecord(span), `source.trust: TRUST_INDEPENDENT on a record of kind "otel-genai-traces"`)
	report := fixtureReport()
	report.Source.Trust = independent
	checkBothWays(t, "an independent span source's report", reportRecord(report), "source.trust: TRUST_INDEPENDENT")
	for name, trust := range map[string]observev1.Trust{"platform": observev1.Trust_TRUST_PLATFORM, "self-reported": observev1.Trust_TRUST_SELF_REPORTED, "unspecified": 0, "undeclared": 99} {
		o := fixtureObservation()
		o.Source.Trust = trust
		checkBothWays(t, "a span, "+name, obsRecord(o), "")
	}
	checkBothWays(t, "an independent connection", obsRecord(fixtureConnection()), "")
	checkBothWays(t, "an independent process", obsRecord(fixtureProcess()), "")
	checkBothWays(t, "an independent egress report", reportRecord(fixtureRefusals()), "")
}

// A report of a kind whose observations name no run casts no doubt on runs.
func TestAReportOfAKindThatNamesNoRunDoubtsNone(t *testing.T) {
	report := func(edit func(r *observev1.ImportReport)) *observev1.Record {
		r := fixtureRefusals()
		r.SchemaVersion, r.Source, r.EveryRunDoubted = "0.4", processSource(), false
		edit(r)
		return reportRecord(r)
	}
	checkBothWays(t, "no doubt", report(func(*observev1.ImportReport) {}), "")
	checkBothWays(t, "every run doubted", report(func(r *observev1.ImportReport) { r.EveryRunDoubted = true }),
		`every_run_doubted: set by a source of kind "host-process-events"`)
	checkBothWays(t, "a run doubted", report(func(r *observev1.ImportReport) { r.DoubtedRunIds = []string{fixtureRunID} }),
		`doubted_run_ids: set by a source of kind "host-process-events"`)
	checkBothWays(t, "an egress report doubting every run", reportRecord(fixtureRefusals()), "")
}

// The doubt a writer gathers from refusals and conflicts is filled into a
// report as runs in doubt only where the kind's observations name a run: a
// process report that refused lines comes out with none, and an egress
// report with every run in doubt, each one the codec writes. A run the
// writer claims is dropped from a process report as well.
func TestDoubtFillsNoRunsIntoAReportOfAKindThatNamesNone(t *testing.T) {
	for name, c := range map[string]struct {
		report *observev1.ImportReport
		every  bool
	}{
		"a process report": {func() *observev1.ImportReport {
			r := fixtureRefusals()
			r.SchemaVersion, r.Source, r.EveryRunDoubted = "0.4", processSource(), false
			return r
		}(), false},
		"a process report that refused nothing": {func() *observev1.ImportReport {
			r := fixtureRefusals()
			r.SchemaVersion, r.Source, r.EveryRunDoubted = "0.4", processSource(), false
			r.Counts = &observev1.ImportCounts{Read: 1, Observed: 1}
			return r
		}(), false},
		"an egress report": {func() *observev1.ImportReport {
			r := fixtureRefusals()
			r.EveryRunDoubted = false
			return r
		}(), true},
	} {
		var d observe.Doubt
		d.Merge(c.report)
		d.Claim(fixtureRunID)
		d.Fill(c.report)
		if c.report.GetEveryRunDoubted() != c.every || len(c.report.GetDoubtedRunIds()) != 0 {
			t.Errorf("%s: every %v, runs %v; want every %v and no runs", name,
				c.report.GetEveryRunDoubted(), c.report.GetDoubtedRunIds(), c.every)
		}
		checkBothWays(t, name, reportRecord(c.report), "")
	}
}
