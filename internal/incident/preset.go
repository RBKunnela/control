package incident

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"unicode"
	"unicode/utf8"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
)

// PresetKind is the format and version an evidence preset names.
const PresetKind = "incident-preset/v1alpha1"

// The bounds of a preset.
const (
	MaxPresetBytes      = 64 << 10
	MaxRequirements     = 64
	MaxKindsPerRequired = 16
	maxPresetIDBytes    = 64
	maxTitleBytes       = 200
)

// The record kinds a requirement may name, each with the inputs that hold
// it. The trail's kinds are an event's payload.
const (
	RecordFinding              = "finding"
	RecordGroup                = "group"
	RecordReview               = "review"
	RecordProposal             = "proposal"
	RecordDecision             = "decision"
	RecordApproval             = "approval"
	RecordResult               = "result"
	RecordFindingEvent         = "finding_event"
	RecordPolicy               = "policy"
	RecordOtherEvent           = "other_event"
	RecordCoverageGap          = "coverage_gap"
	RecordStop                 = "stop"
	RecordCovered              = "covered"
	RecordLift                 = "lift"
	RecordCheckpoint           = "checkpoint"
	RecordReactionAttempt      = "reaction_attempt"
	RecordNotificationDelivery = "notification_delivery"
)

var recordInputs = map[string][]string{
	RecordFinding:              {InputFindings, InputDetectorFindings},
	RecordGroup:                {InputFindings, InputDetectorFindings},
	RecordReview:               {InputReviews},
	RecordProposal:             {InputTrail},
	RecordDecision:             {InputTrail},
	RecordApproval:             {InputTrail},
	RecordResult:               {InputTrail},
	RecordFindingEvent:         {InputTrail},
	RecordPolicy:               {InputTrail},
	RecordOtherEvent:           {InputTrail},
	RecordCoverageGap:          {InputCoverage},
	RecordStop:                 {InputStops},
	RecordCovered:              {InputStops},
	RecordLift:                 {InputStops},
	RecordCheckpoint:           {InputCheckpoints},
	RecordReactionAttempt:      {InputReactionAttempts},
	RecordNotificationDelivery: {InputNotification},
}

// Requirement is one named requirement of a preset and the record kinds
// that bear on it.
type Requirement struct {
	ID, Title string
	Kinds     []string
}

// Preset maps named requirements to the record kinds that bear on them. It
// states what to collect, never whether anything is met.
type Preset struct {
	ID           string
	Requirements []Requirement
}

type presetDoc struct {
	Kind         string           `json:"kind"`
	PresetID     string           `json:"preset_id"`
	Requirements []requirementDoc `json:"requirements"`
}

type requirementDoc struct {
	RequirementID string   `json:"requirement_id"`
	Title         string   `json:"title"`
	Records       []string `json:"records"`
}

// ReadPreset reads a preset: one strict JSON object of at most
// MaxPresetBytes of exactly the members kind, preset_id and requirements,
// each requirement exactly requirement_id, title and records. A preset that
// asks for a verdict, a pass, a score or anything else the format does not
// name is refused, as is a kind or version other than PresetKind, an id
// that is not 1 to 64 bytes of [a-z0-9._-], a title past 200 bytes or not
// printable on one line, an id twice, a record kind this build does not
// name or one named twice, and more than MaxRequirements requirements or
// MaxKindsPerRequired kinds in one.
func ReadPreset(raw []byte) (*Preset, error) {
	if len(raw) > MaxPresetBytes {
		return nil, fmt.Errorf("%w: %d bytes, bound %d", ErrPreset, len(raw), MaxPresetBytes)
	}
	if err := strictObject(bytes.TrimSpace(raw)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPreset, err)
	}
	var doc presetDoc
	if err := decode(bytes.TrimSpace(raw), &doc); err != nil {
		return nil, fmt.Errorf("%w: %w; a preset names requirements and record kinds, never a verdict", ErrPreset, err)
	}
	switch {
	case doc.Kind != PresetKind:
		return nil, fmt.Errorf("%w: kind %s, want %s", ErrPreset, strconv.QuoteToASCII(doc.Kind), PresetKind)
	case !presetID(doc.PresetID):
		return nil, fmt.Errorf("%w: preset_id is not 1 to %d bytes of [a-z0-9._-]", ErrPreset, maxPresetIDBytes)
	case len(doc.Requirements) == 0 || len(doc.Requirements) > MaxRequirements:
		return nil, fmt.Errorf("%w: %d requirements, want 1 to %d", ErrPreset, len(doc.Requirements), MaxRequirements)
	}
	p := &Preset{ID: doc.PresetID}
	for i, r := range doc.Requirements {
		req, err := r.read()
		if err != nil {
			return nil, fmt.Errorf("%w: requirements[%d]: %w", ErrPreset, i, err)
		}
		if slices.ContainsFunc(p.Requirements, func(o Requirement) bool { return o.ID == req.ID }) {
			return nil, fmt.Errorf("%w: requirements[%d]: requirement_id named twice", ErrPreset, i)
		}
		p.Requirements = append(p.Requirements, req)
	}
	return p, nil
}

func (r requirementDoc) read() (Requirement, error) {
	switch {
	case !presetID(r.RequirementID):
		return Requirement{}, fmt.Errorf("requirement_id is not 1 to %d bytes of [a-z0-9._-]", maxPresetIDBytes)
	case !title(r.Title):
		return Requirement{}, fmt.Errorf("title is not 1 to %d bytes printable on one line", maxTitleBytes)
	case len(r.Records) == 0 || len(r.Records) > MaxKindsPerRequired:
		return Requirement{}, fmt.Errorf("%d record kinds, want 1 to %d", len(r.Records), MaxKindsPerRequired)
	}
	for i, k := range r.Records {
		if _, ok := recordInputs[k]; !ok || slices.Contains(r.Records[:i], k) {
			return Requirement{}, fmt.Errorf("record kind %s is not one this build names, or is named twice", strconv.QuoteToASCII(k))
		}
	}
	return Requirement{ID: r.RequirementID, Title: r.Title, Kinds: slices.Clone(r.Records)}, nil
}

func presetID(s string) bool {
	if s == "" || len(s) > maxPresetIDBytes {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func title(s string) bool {
	if s == "" || len(s) > maxTitleBytes || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}

// requirements is, per requirement, the records of p of the kinds it names,
// with the inputs they are from, and the inputs of those kinds p states
// missing or gapped.
func (pr *Preset) requirements(p *Package) []RequirementRecord {
	found := p.recordRefs()
	var out []RequirementRecord
	for _, req := range pr.Requirements {
		r := RequirementRecord{Type: typeRequirement, RequirementID: req.ID, Title: req.Title, RecordKinds: slices.Clone(req.Kinds),
			Records: []RecordRef{}, InputsMissing: []string{}, InputsGapped: []string{}, Scope: p.Header.Scope}
		var names []string
		for _, k := range req.Kinds {
			r.Records = append(r.Records, found[k]...)
			names = append(names, recordInputs[k]...)
		}
		for _, in := range p.Inputs {
			if !slices.Contains(names, in.Input) {
				continue
			}
			switch in.State {
			case StateMissing:
				r.InputsMissing = append(r.InputsMissing, in.ID)
			case StateGapped:
				r.InputsGapped = append(r.InputsGapped, in.ID)
			}
		}
		out = append(out, r)
	}
	return out
}

// recordRefs is every record of p by the record kind a preset names it by.
func (p *Package) recordRefs() map[string][]RecordRef {
	out := map[string][]RecordRef{}
	for _, g := range p.Groups {
		out[RecordGroup] = append(out[RecordGroup], RecordRef{Type: typeGroup, ID: g.GroupID, From: p.groupFrom()})
	}
	for _, f := range p.Findings {
		out[RecordFinding] = append(out[RecordFinding], RecordRef{Type: typeFinding, ID: f.FindingID, From: f.From})
	}
	for _, r := range p.Reviews {
		id := r.Target.FindingID + r.Target.GroupID + "#" + strconv.FormatInt(r.Revision, 10)
		out[RecordReview] = append(out[RecordReview], RecordRef{Type: typeReview, ID: id, From: r.From})
	}
	for _, e := range p.Events {
		k := e.recordKind()
		out[k] = append(out[k], RecordRef{Type: typeEvent, ID: e.EventID, From: e.From})
	}
	for _, c := range p.CoverageGaps {
		out[RecordCoverageGap] = append(out[RecordCoverageGap], RecordRef{Type: typeCoverageGap, ID: c.Row + ":" + c.Item, From: c.From})
	}
	for _, s := range p.Stops {
		out[RecordStop] = append(out[RecordStop], RecordRef{Type: typeStop, ID: s.EntryID, From: s.From})
	}
	for _, c := range p.Covered {
		out[RecordCovered] = append(out[RecordCovered], RecordRef{Type: typeCovered, ID: "line " + strconv.FormatInt(c.Line, 10), From: c.From})
	}
	for _, l := range p.Lifts {
		out[RecordLift] = append(out[RecordLift], RecordRef{Type: typeLift, ID: "line " + strconv.FormatInt(l.Line, 10), From: l.From})
	}
	for _, c := range p.Checkpoints {
		id := c.PlaneID + "#" + strconv.FormatUint(c.Sequence, 10)
		out[RecordCheckpoint] = append(out[RecordCheckpoint], RecordRef{Type: typeCheckpoint, ID: id, From: c.From})
	}
	return out
}

// groupFrom is the first findings input a member of the group is from.
func (p *Package) groupFrom() string {
	if len(p.Findings) > 0 {
		return p.Findings[0].From
	}
	return ""
}

func (e EventRecord) recordKind() string {
	switch {
	case e.Decision != nil:
		return RecordDecision
	case e.Approval != nil:
		return RecordApproval
	case e.Result != nil:
		return RecordResult
	case e.Finding != nil:
		return RecordFindingEvent
	case e.Policy != nil:
		return RecordPolicy
	case e.Kind == controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED.String():
		return RecordProposal
	}
	return RecordOtherEvent
}
