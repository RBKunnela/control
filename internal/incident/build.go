package incident

import (
	"fmt"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/reviewlog/review"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Limits lowers the bounds of a package; a zero member keeps its bound.
type Limits struct {
	Records int
	Bytes   int
}

func (l Limits) resolved() (int, int, error) {
	records, size := l.Records, l.Bytes
	if records == 0 {
		records = MaxRecords
	}
	if size == 0 {
		size = MaxBytes
	}
	if records < 0 || records > MaxRecords || size < 0 || size > MaxBytes {
		return 0, 0, fmt.Errorf("%w: limits %d records, %d bytes, past %d and %d", ErrBound, l.Records, l.Bytes, MaxRecords, MaxBytes)
	}
	return records, size, nil
}

// Export writes the package of in: the header, every input and its state,
// the scope's group, findings, reviews, trail events, coverage gaps, stop,
// covered and lift lines, every checkpoint, then what each requirement of
// in's preset found, and the trailer. It refuses, writing nothing, a scope
// it cannot find, an input of another tenant or project, and a package
// past lim, which counts every line.
func Export(in Input, lim Limits) ([]byte, error) {
	records, size, err := lim.resolved()
	if err != nil {
		return nil, err
	}
	p, err := build(&in)
	if err != nil {
		return nil, err
	}
	return p.marshal(records, size)
}

func build(in *Input) (*Package, error) {
	s, err := in.checked()
	if err != nil {
		return nil, err
	}
	p := &Package{Header: Header{Type: typeHeader, Kind: Kind, TenantID: in.Tenant, ProjectID: in.Project, Scope: in.Scope},
		Inputs: in.inputRecords()}
	if s.group != nil {
		p.Groups = []GroupRecord{groupRecord(*s.group)}
	}
	for _, f := range s.findings {
		p.Findings = append(p.Findings, findingRecord(f.from, f.rec))
	}
	p.addReviewsAndEvents(in, s)
	p.addGapsStopsAndCheckpoints(in, s)
	if in.Preset != nil {
		p.Header.PresetID = in.Preset.ID
		p.Requirements = in.Preset.requirements(p)
	}
	return p, nil
}

// checked is the scope of in once its tenant, project, target and every
// input's project are checked.
func (in *Input) checked() (*scoped, error) {
	if in.Tenant == "" || in.Project == "" {
		return nil, fmt.Errorf("%w: name the tenant and the project", ErrScope)
	}
	if err := in.Scope.check(); err != nil {
		return nil, err
	}
	if err := in.checkProject(); err != nil {
		return nil, err
	}
	return in.scope()
}

// addReviewsAndEvents adds what the reviews log and the trail hold of scope
// s.
func (p *Package) addReviewsAndEvents(in *Input, s *scoped) {
	if in.Reviews != nil {
		for _, l := range in.Reviews.Lines {
			if s.namesReview(l.Review) {
				p.Reviews = append(p.Reviews, reviewRecord(in.Reviews.LogID, l))
			}
		}
	}
	if in.Trail != nil {
		for _, ev := range in.Trail.Events {
			if s.namesEvent(ev) {
				p.Events = append(p.Events, eventRecord(ev))
			}
		}
	}
}

// addGapsStopsAndCheckpoints adds the gap rows of the coverage lines, what
// the stop list holds of scope s, and every checkpoint, not verified.
func (p *Package) addGapsStopsAndCheckpoints(in *Input, s *scoped) {
	if in.Coverage != nil {
		for _, r := range in.Coverage.Rows {
			if r.Gap {
				p.CoverageGaps = append(p.CoverageGaps, CoverageGapRecord{Type: typeCoverageGap, From: InputCoverage,
					Row: r.Row, Item: r.Item, State: r.State, Reason: r.Reason})
			}
		}
	}
	if in.Stops != nil {
		p.addStops(s.stopLines(in.Stops.Lines))
	}
	if in.Checkpoints != nil {
		for _, e := range in.Checkpoints.Entries {
			p.Checkpoints = append(p.Checkpoints, CheckpointRecord{Type: typeCheckpoint, From: InputCheckpoints, PlaneID: e.Plane,
				Sequence: e.Sequence, Digest: e.Digest, Verification: NotVerified})
		}
	}
}

func groupRecord(g review.Group) GroupRecord {
	return GroupRecord{Type: typeGroup, GroupID: g.ID, By: string(g.By), Members: members(g.Members), MembersDigest: g.Digest}
}

func members(ms []review.Member) []Member {
	out := make([]Member, 0, len(ms))
	for _, m := range ms {
		out = append(out, Member{FindingID: m.FindingID, Verdict: m.Verdict})
	}
	return out
}

// findingRecord copies the members of f a package carries, each by name.
// What the finding recommends, the frameworks it maps to, its free evidence
// references and its resource anchor are left out.
func findingRecord(from string, f *findingv1alpha1.FindingRecord) FindingRecord {
	fd := f.GetFinding()
	r := FindingRecord{Type: typeFinding, From: from, FindingID: fd.GetFindingId(), RuleID: fd.GetRuleId(), RuleVersion: fd.GetRuleVersion(),
		Verdict: fd.GetVerdict().String(), Severity: fd.GetSeverity().String(), Source: fd.GetSource().String(),
		Escalation: f.GetEscalation().String(), RunID: fd.GetRunId(), RequestID: fd.GetRequestId(), SupervisedRunID: f.GetSupervisedRunId(),
		Refs: []Ref{}, RefsLeftOut: f.GetRefsLeftOut()}
	if fd.ConfidencePermille != nil {
		c := fd.GetConfidencePermille()
		r.ConfidencePermille = &c
	}
	if p := f.GetProcedure(); p != nil {
		r.Procedure = &Procedure{ProcedureID: p.GetProcedureId(), Version: p.GetVersion(), Digest: p.GetDigest()}
	}
	if d := f.GetDetector(); d != nil {
		r.Detector = &Detector{DetectorID: d.GetDetectorId(), Version: d.GetVersion(), DescriptorDigest: d.GetDescriptorDigest()}
		if rp := d.GetRulePack(); rp != nil {
			r.Detector.RulePack = &RulePack{PackID: rp.GetPackId(), Version: rp.GetVersion(), Digest: rp.GetDigest()}
		}
	}
	for _, ref := range f.GetRefs() {
		switch {
		case ref.GetEvent() != nil:
			e := ref.GetEvent()
			r.Refs = append(r.Refs, Ref{EventID: e.GetEventId(), RequestID: e.GetRequestId(), RunID: e.GetRunId()})
		case ref.GetObservation() != nil:
			o := ref.GetObservation()
			r.Refs = append(r.Refs, Ref{SourceID: o.GetSourceId(), ObservationID: o.GetObservationId()})
		}
	}
	return r
}

func reviewRecord(logID string, l review.Line) ReviewRecord {
	rv := l.Review
	r := ReviewRecord{Type: typeReview, From: InputReviews, State: string(rv.State), Disposition: string(rv.Disposition),
		Revision: rv.Revision, ReviewedAt: rv.ReviewedAt.UTC().Format(time.RFC3339), Author: rv.Author,
		Authority: string(l.Authority.Kind), Note: rv.Note, LogID: logID, LineDigest: l.Digest}
	if rv.Target.Group.ID == "" {
		r.Target = ReviewTarget{FindingID: rv.Target.FindingID, Verdict: rv.Target.Verdict}
	} else {
		g := rv.Target.Group
		r.Target = ReviewTarget{GroupID: g.ID, By: string(g.By), Members: members(g.Members), MembersDigest: g.Digest}
	}
	if a := l.Authority; a.Kind == review.AuthorityRoster {
		r.Roster = &Roster{Issuer: a.Issuer, Subject: a.Subject, KeyID: a.KeyID, RosterSerial: a.RosterSerial, RosterDigest: a.RosterDigest}
	}
	return r
}

// eventRecord copies an event's ids and kind and, of its payload, the
// references the format names. A proposal's envelope, which holds the
// call's arguments when capture is on, contributes nothing.
func eventRecord(ev *controlv1.Event) EventRecord {
	r := EventRecord{Type: typeEvent, From: InputTrail, EventID: ev.GetEventId(), Kind: ev.GetKind().String(),
		RequestID: ev.GetRequestId(), RunID: ev.GetRunId(), OccurredAt: instant(ev.GetOccurredAt())}
	switch {
	case ev.GetDecision() != nil:
		d := ev.GetDecision()
		r.Decision = &DecisionRef{DecisionID: d.GetDecisionId(), ActionDigest: d.GetActionDigest(), PolicyBundleDigest: d.GetPolicyBundleDigest(),
			PolicyRuleIDs: d.GetPolicyRuleIds(), Verdict: d.GetVerdict().String(), ReasonCodes: d.GetReasonCodes(),
			EnforcementMode: d.GetEnforcementMode().String()}
	case ev.GetApproval() != nil:
		a := ev.GetApproval()
		r.Approval = &ApprovalRef{ApprovalID: a.GetApprovalId(), ActionDigest: a.GetActionDigest(), PolicyBundleDigest: a.GetPolicyBundleDigest(),
			State: a.GetState().String(), ExpiresAt: instant(a.GetExpiresAt())}
	case ev.GetResult() != nil:
		x := ev.GetResult()
		r.Result = &ResultRef{ExecutionID: x.GetExecutionId(), Status: x.GetStatus().String(), ExecutedActionDigest: x.GetExecutedActionDigest()}
	case ev.GetFinding() != nil:
		f := ev.GetFinding()
		r.Finding = &FindingRef{FindingID: f.GetFindingId(), RuleID: f.GetRuleId(), RuleVersion: f.GetRuleVersion(), Verdict: f.GetVerdict().String()}
	case ev.GetPolicy() != nil:
		p := ev.GetPolicy()
		r.Policy = &PolicyRef{BundleID: p.GetBundleId(), Version: p.GetVersion(), Digest: p.GetDigest()}
	}
	return r
}

// instant is t in RFC 3339 in UTC, and empty for no time or one out of
// range.
func instant(t *timestamppb.Timestamp) string {
	if t == nil || t.CheckValid() != nil {
		return ""
	}
	return t.AsTime().UTC().Format(time.RFC3339Nano)
}

func (p *Package) addStops(lines []StopLine) {
	for _, l := range lines {
		switch l.Kind {
		case StopKindStop:
			p.Stops = append(p.Stops, StopRecord{Type: typeStop, From: InputStops, Line: l.Line, EntryID: l.EntryID, FindingID: l.FindingID,
				RunID: l.RunID, Scope: stopTarget(l)[0], Subject: stopTarget(l)[1], ProcedureID: l.ProcedureID,
				ProcedureVersion: l.ProcedureVersion, ProcedureDigest: l.ProcedureDigest, RuleID: l.RuleID, RuleVersion: l.RuleVersion,
				CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt})
		case StopKindCovered:
			p.Covered = append(p.Covered, CoveredRecord{Type: typeCovered, From: InputStops, Line: l.Line, FindingID: l.FindingID,
				RunID: l.RunID, Scope: stopTarget(l)[0], Subject: stopTarget(l)[1], CreatedAt: l.CreatedAt})
		case StopKindLift:
			p.Lifts = append(p.Lifts, LiftRecord{Type: typeLift, From: InputStops, Line: l.Line, Scope: stopTarget(l)[0],
				Subject: stopTarget(l)[1], ThroughLine: l.ThroughLine})
		}
	}
}
