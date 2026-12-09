package observe

import (
	"bytes"
	"fmt"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
)

// recordsIDDomain separates the id of an observation an outside sensor wrote
// from every other SHA-256 the product takes, a span's read from a trace
// among them, so a line written in the record's form never shares an id with
// one this product derived.
const recordsIDDomain = "observation-id:records:1"

// RecordsID derives the id of an observation of kind observation-records
// from the members that identify the event: "obs-" and the first 32
// lowercase hex digits of SHA-256 over the domain, the tenant, project and
// source ids, and the trace and span ids, each preceded by its length as
// eight big-endian bytes. The sensor supplies an id; its importer derives
// this one and refuses a line whose id differs.
func RecordsID(o *observev1.Observation) string {
	c := o.GetCorrelation()
	return contentID(recordsIDDomain, o.GetTenantId(), o.GetProjectId(), o.GetSource().GetSourceId(), c.GetTraceId(), c.GetSpanId())
}

// Ended reports a stage read as completed or failed: a span that ended.
func Ended(s observev1.Stage) bool {
	s = StageOf(s)
	return s == observev1.Stage_STAGE_COMPLETED || s == observev1.Stage_STAGE_FAILED
}

// checkRecordsSpan holds a span of kind observation-records to what its id
// and its importer allow: it ended, since its id names the span and not a
// stage of it, and it counts no content dropped, since only its sensor could
// have counted that and nothing checked the number.
func checkRecordsSpan(o *observev1.Observation) error {
	switch {
	case !Ended(o.GetStage()):
		return fmt.Errorf("%w: stage: %s from a source of kind %q, which writes ended spans only", ErrLine, o.GetStage(), KindObservationRecords)
	case o.GetContentAttributesDropped() != 0:
		return fmt.Errorf("%w: content_attributes_dropped: set by a source of kind %q", ErrLine, KindObservationRecords)
	}
	return nil
}

// DecodeRecord reads one line as UnmarshalLine does, refusing what its
// decoder refuses: a line over MaxLineBytes, a blank one, an unknown,
// duplicate or null member and a member spelled at its default. It judges no
// rule of the record itself, so an importer can complete a record its source
// wrote before MarshalLine judges it whole.
func DecodeRecord(line []byte) (*observev1.Record, error) {
	if n := len(bytes.TrimSuffix(line, []byte("\n"))); n > MaxLineBytes {
		return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrLineTooLong, n, MaxLineBytes)
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, fmt.Errorf("%w: blank", ErrLine)
	}
	r := &observev1.Record{}
	if err := unmarshalStrict(line, r); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLine, err)
	}
	if err := checkSpelledSet(line, r.ProtoReflect()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLine, err)
	}
	return r, nil
}
