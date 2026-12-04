package proclog

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	observev1 "github.com/guardana/control/api/gen/go/guardana/control/observe/v1alpha1"
	"github.com/guardana/control/internal/observe"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Batch is what one import yields: the observations in input order and the
// report that accounts for every line read.
type Batch struct {
	Observations []*observev1.Observation
	Report       *observev1.ImportReport
}

// Import reads r's complete lines as JSON objects and maps each to one
// process observation under the descriptor's mapping. It returns an error
// only when r fails or the descriptor or receive time cannot be served; bad
// input is counted in the report, never an error. Every complete line is read
// and lands in exactly one of observed and refused, and each refusal is
// counted under its reason.
func Import(r io.Reader, desc *observev1.SourceDescriptor, descriptorSHA256 string, received time.Time) (Batch, error) {
	if r == nil {
		return Batch{}, errors.New("proclog: no input")
	}
	if err := checkDescriptor(desc, descriptorSHA256); err != nil {
		return Batch{}, err
	}
	rt := timestamppb.New(received)
	if received.IsZero() || rt.CheckValid() != nil {
		return Batch{}, fmt.Errorf("%w: %v", ErrReceived, received)
	}
	mapped, err := mapping(desc.GetHostProcessEvents().GetFields())
	if err != nil {
		return Batch{}, err
	}
	im := &importer{desc: desc, sha: descriptorSHA256, received: rt, mapped: mapped, counts: &observev1.ImportCounts{}}
	in := newLines(r)
	for {
		line, tooLong, ok, err := in.next()
		if err != nil {
			return Batch{}, fmt.Errorf("proclog: reading input: %w", err)
		}
		if !ok {
			break
		}
		im.counts.Read++
		if tooLong {
			im.refuse(reasonTooLong)
			continue
		}
		im.line(line)
	}
	return Batch{Observations: im.observations, Report: im.report(in)}, nil
}

// importer accumulates one import. earliest and latest span the event times
// of the processes observed.
type importer struct {
	desc             *observev1.SourceDescriptor
	sha              string
	received         *timestamppb.Timestamp
	mapped           map[string]field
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
	vals, reason := decodeLine(line, im.mapped)
	if reason != "" {
		im.refuse(reason)
		return
	}
	at, ok := eventTime(vals[fieldTime], im.desc.GetHostProcessEvents().GetFields().GetTimeFormat())
	if !ok {
		im.refuse(reasonTime)
		return
	}
	exe := vals[fieldExecutable]
	if exe.kind != kindString || !observe.ValidExecutable(exe.text) {
		im.refuse(reasonExecutable)
		return
	}
	o := &observev1.Observation{
		SchemaVersion: observe.SchemaVersion04,
		TenantId:      im.desc.GetTenantId(),
		ProjectId:     im.desc.GetProjectId(),
		Source:        im.source(),
		EventTime:     at,
		ReceivedTime:  copyTime(im.received),
		Stage:         observev1.Stage_STAGE_INDIRECT,
		Subject:       &observev1.Subject{Kind: observev1.SubjectKind_SUBJECT_KIND_PROCESS, Name: exe.text},
		Correlation:   &observev1.Correlation{Basis: observev1.Basis_BASIS_NONE},
		Process:       im.process(vals),
	}
	o.ObservationId = observe.ProcessID(o)
	im.observations = append(im.observations, o)
	im.counts.Observed++
	im.heard(at)
}

// process reads the optional values. A malformed one is dropped and counted,
// and the line kept; an unset one is nothing to drop.
func (im *importer) process(vals values) *observev1.Process {
	p := &observev1.Process{}
	drop := func(v value, keep func(value) bool) {
		if !v.unset() && !keep(v) {
			im.counts.StringsDropped++
		}
	}
	drop(vals[fieldPID], func(v value) bool {
		n, ok := processID(v)
		p.Pid = n
		return ok
	})
	drop(vals[fieldPPID], func(v value) bool {
		n, ok := processID(v)
		p.Ppid = n
		return ok
	})
	drop(vals[fieldUser], func(v value) bool {
		if !account(v) {
			return false
		}
		p.User = v.text
		return true
	})
	return p
}

// account reports a user value with the shape of an account: a name
// observe.ValidUser takes, or a uid written in plain digits that fits in 32
// bits, so that one uid has one spelling.
func account(v value) bool {
	switch v.kind {
	case kindString:
		return observe.ValidUser(v.text)
	case kindNumber:
		n, err := strconv.ParseUint(v.text, 10, 64)
		return err == nil && n <= math.MaxUint32
	}
	return false
}

// processID reads a process id a record carries: an unsigned number that
// fits in 32 bits.
func processID(v value) (uint32, bool) {
	n, ok := v.unsigned()
	if !ok || n > math.MaxUint32 {
		return 0, false
	}
	return uint32(n), true
}

func (im *importer) source() *observev1.SourceRef {
	return &observev1.SourceRef{
		SourceId:         im.desc.GetSourceId(),
		DescriptorSha256: im.sha,
		Trust:            im.desc.GetTrust(),
		Kind:             observe.KindHostProcessEvents,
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

// report is SchemaVersion04, as every record naming this kind is, and names
// no run in doubt: a process names no run.
func (im *importer) report(in *lines) *observev1.ImportReport {
	return &observev1.ImportReport{
		SchemaVersion:        observe.SchemaVersion04,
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
