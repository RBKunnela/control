package obsrecords

import (
	"errors"
	"fmt"
	"io"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// MaxBatchLines bounds the lines one import judges. Every line past it is
// read and refused unjudged, so one input cannot hold an unbounded batch in
// memory, and what it left out is counted.
const MaxBatchLines = 1 << 16

// The reasons a line is refused for, the keys of refused_by, in the order
// they are tried: a line is counted under the first that applies.
const (
	reasonBatch      = "over_batch"
	reasonTooLong    = "line_too_long"
	reasonNotRecord  = "not_a_record"
	reasonReport     = "import_report"
	reasonVersion    = "schema_version"
	reasonSource     = "source"
	reasonReceived   = "received_time"
	reasonTenant     = "tenant"
	reasonProject    = "project"
	reasonRun        = "run"
	reasonText       = "text"
	reasonContent    = "content_dropped"
	reasonStage      = "stage"
	reasonID         = "observation_id"
	reasonIncomplete = "record"
)

// Batch is what one import yields: the observations in input order and the
// report that accounts for every line read.
type Batch struct {
	Observations []*observev1.Observation
	Report       *observev1.ImportReport
}

// Import reads r's complete lines, each one observation record, and keeps
// each the rules of the package take. It returns an error only when r fails
// or the descriptor or arrival time cannot be served; bad input is counted
// in the report, never an error. Every complete line is read and lands in
// exactly one of observed and refused, and each refusal is counted under its
// reason. The report holds the importer's counts alone. Its earliest event
// time against its arrival time is the lag of the batch.
func Import(r io.Reader, desc *observev1.SourceDescriptor, descriptorSHA256 string, received time.Time) (Batch, error) {
	if r == nil {
		return Batch{}, errors.New("obsrecords: no input")
	}
	if err := checkDescriptor(desc, descriptorSHA256); err != nil {
		return Batch{}, err
	}
	rt := timestamppb.New(received)
	if received.IsZero() || rt.CheckValid() != nil {
		return Batch{}, fmt.Errorf("%w: %v", ErrReceived, received)
	}
	im := &importer{desc: desc, sha: descriptorSHA256, received: rt, counts: &observev1.ImportCounts{}}
	in := newLines(r)
	for {
		line, tooLong, ok, err := in.next()
		if err != nil {
			return Batch{}, fmt.Errorf("obsrecords: reading input: %w", err)
		}
		if !ok {
			break
		}
		im.counts.Read++
		switch {
		case im.counts.Read > MaxBatchLines:
			im.refuse(reasonBatch)
		case tooLong:
			im.refuse(reasonTooLong)
		default:
			im.line(line)
		}
	}
	return Batch{Observations: im.observations, Report: im.report(in)}, nil
}

// importer accumulates one import. earliest and latest span the event times
// of the observations kept.
type importer struct {
	desc             *observev1.SourceDescriptor
	sha              string
	received         *timestamppb.Timestamp
	counts           *observev1.ImportCounts
	observations     []*observev1.Observation
	earliest, latest *timestamppb.Timestamp
}

func (im *importer) refuse(reason string) {
	if im.counts.RefusedBy == nil {
		im.counts.RefusedBy = map[string]uint64{}
	}
	im.counts.RefusedBy[reason]++
	im.counts.Refused++
}

func (im *importer) line(line []byte) {
	o, reason := im.judge(line)
	if reason != "" {
		im.refuse(reason)
		return
	}
	im.observations = append(im.observations, o)
	im.counts.Observed++
	if at := o.GetEventTime(); at != nil {
		im.heard(at)
	}
}

// judge reads one line strictly, refuses what it may not state, completes
// it with the descriptor's source and the arrival time under the version
// this build writes, derives its id and holds the whole record to the codec.
func (im *importer) judge(line []byte) (*observev1.Observation, string) {
	r, err := observe.DecodeRecord(line)
	switch {
	case err != nil:
		return nil, reasonNotRecord
	case r.GetImportReport() != nil:
		return nil, reasonReport
	case r.GetObservation() == nil:
		return nil, reasonNotRecord
	}
	o := r.GetObservation()
	if reason := im.claims(o); reason != "" {
		return nil, reason
	}
	o.SchemaVersion, o.Source, o.ReceivedTime = observe.SchemaVersion10, im.source(), copyTime(im.received)
	if o.GetObservationId() != observe.RecordsID(o) {
		return nil, reasonID
	}
	if _, err := observe.MarshalLine(r); err != nil {
		return nil, reasonIncomplete
	}
	return o, ""
}

// claims names the first thing o states that only the descriptor or the
// importer may state, or that its kind does not allow, or "".
func (im *importer) claims(o *observev1.Observation) string {
	c := o.GetCorrelation()
	switch {
	case o.GetSchemaVersion() != observe.SchemaVersion05 && o.GetSchemaVersion() != observe.SchemaVersion10:
		return reasonVersion
	case o.GetSource() != nil:
		return reasonSource
	case o.GetReceivedTime() != nil:
		return reasonReceived
	case o.GetTenantId() != im.desc.GetTenantId():
		return reasonTenant
	case o.GetProjectId() != im.desc.GetProjectId():
		return reasonProject
	case c.GetRunId() != "" || observe.BasisOf(c.GetBasis()) != observev1.Basis_BASIS_NONE:
		return reasonRun
	case !texts(o):
		return reasonText
	case o.GetContentAttributesDropped() != 0:
		return reasonContent
	case !observe.Ended(o.GetStage()):
		return reasonStage
	}
	return ""
}

// texts reports whether every text member o carries is text a record keeps.
func texts(o *observev1.Observation) bool {
	s := o.GetSubject()
	for _, v := range []string{s.GetName(), s.GetOperation(), s.GetProvider(), s.GetServerAddress(), o.GetOutcome().GetErrorType()} {
		if v != "" && !observe.CopyableText(v) {
			return false
		}
	}
	return true
}

func (im *importer) source() *observev1.SourceRef {
	return &observev1.SourceRef{
		SourceId:         im.desc.GetSourceId(),
		DescriptorSha256: im.sha,
		Trust:            im.desc.GetTrust(),
		Kind:             observe.KindObservationRecords,
	}
}

func (im *importer) heard(at *timestamppb.Timestamp) {
	if im.earliest == nil || before(at, im.earliest) {
		im.earliest = at
	}
	if im.latest == nil || before(im.latest, at) {
		im.latest = at
	}
}

func before(a, b *timestamppb.Timestamp) bool {
	return a.GetSeconds() < b.GetSeconds() || (a.GetSeconds() == b.GetSeconds() && a.GetNanos() < b.GetNanos())
}

// copyTime gives each record its own copy, so a caller that changes one
// record's time changes no other.
func copyTime(t *timestamppb.Timestamp) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return &timestamppb.Timestamp{Seconds: t.GetSeconds(), Nanos: t.GetNanos()}
}

// report is SchemaVersion10, as every record this build writes is, and names
// no run in doubt: an observation of this kind names no run.
func (im *importer) report(in *lines) *observev1.ImportReport {
	return &observev1.ImportReport{
		SchemaVersion:        observe.SchemaVersion10,
		TenantId:             im.desc.GetTenantId(),
		ProjectId:            im.desc.GetProjectId(),
		Source:               im.source(),
		ReceivedTime:         copyTime(im.received),
		InputFirstLineSha256: in.firstLineSHA256(),
		InputBytes:           in.consumed,
		Counts:               im.counts,
		EarliestEventTime:    copyTime(im.earliest),
		LatestEventTime:      copyTime(im.latest),
	}
}
