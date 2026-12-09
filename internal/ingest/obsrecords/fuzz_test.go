package obsrecords_test

import (
	"bytes"
	"testing"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/ingest/obsrecords"
	"github.com/guardana/control/internal/observe"
)

// FuzzImport: every complete line lands in exactly one of observed and
// refused, and every observation kept carries the descriptor's source, the
// arrival time and the id the importer derives, and is a line the log
// writes and reads back.
func FuzzImport(f *testing.F) {
	f.Add([]byte(keptLine + "\n"))
	f.Add([]byte(keptLine + "\n" + keptLine))
	f.Add([]byte(`{"observation":{"schemaVersion":"0.5","source":{"trust":"TRUST_INDEPENDENT"}}}` + "\n"))
	f.Add([]byte(`{"importReport":{}}` + "\n\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		d, sha := fixture(t)
		b, err := obsrecords.Import(bytes.NewReader(in), d, sha, arrival)
		if err != nil {
			t.Fatal(err)
		}
		c := b.Report.GetCounts()
		var lines uint64
		for _, b := range in {
			if b == '\n' {
				lines++
			}
		}
		if c.GetRead() != lines || c.GetRead() != c.GetObserved()+c.GetRefused() {
			t.Fatalf("%d line(s), counts %v", lines, c)
		}
		for _, o := range b.Observations {
			checkKept(t, o, d, sha)
		}
	})
}

// checkKept holds a kept observation to what only its descriptor and its
// importer state, and to a line the log writes and reads back.
func checkKept(t *testing.T, o *observev1.Observation, d *observev1.SourceDescriptor, sha string) {
	t.Helper()
	src := o.GetSource()
	if src.GetSourceId() != d.GetSourceId() || src.GetTrust() != d.GetTrust() || src.GetDescriptorSha256() != sha ||
		!o.GetReceivedTime().AsTime().Equal(arrival) || o.GetObservationId() != observe.RecordsID(o) {
		t.Fatalf("a kept observation states what its line may not: %v", o)
	}
	line, err := observe.MarshalLine(&observev1.Record{Record: &observev1.Record_Observation{Observation: o}})
	if err != nil {
		t.Fatalf("a kept observation the log refuses: %v", err)
	}
	if _, err := observe.UnmarshalLine(line); err != nil {
		t.Fatalf("a kept observation the log does not read back: %v", err)
	}
}
