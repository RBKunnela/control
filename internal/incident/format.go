package incident

import (
	"crypto/sha256"
	"encoding/hex"
)

// Kind is the format and version a package's header names.
const Kind = "incident-package/v1alpha1"

// Error is a refusal by this package, matched with errors.Is.
type Error string

// Error returns the refusal's text.
func (e Error) Error() string { return string(e) }

// The refusals. None writes a byte of a package.
const (
	// ErrScope is a scope that names no tenant, project or target, more than
	// one target, or a finding or group the findings given do not hold.
	ErrScope Error = "incident: the scope is refused"
	// ErrCrossProject is an input holding a record of another tenant or
	// project than the scope's.
	ErrCrossProject Error = "incident: an input holds a record of another tenant or project"
	// ErrBound is a package that would pass its bound on records or bytes.
	ErrBound Error = "incident: the package would pass its bound"
	// ErrInput is an input this package cannot state anything from.
	ErrInput Error = "incident: an input is refused"
	// ErrPackage is bytes that are not a package this build reads.
	ErrPackage Error = "incident: not an incident package this build reads"
	// ErrVersion is a package of another kind or version, refused rather
	// than read as this one.
	ErrVersion Error = "incident: a package of a kind or version this build does not read"
	// ErrPreset is a preset this build does not read.
	ErrPreset Error = "incident: the preset is refused"
)

// The bounds of a package; Limits may only lower them.
const (
	MaxRecords = 10_000
	MaxBytes   = 16 << 20
)

// The states of an input.
const (
	StateComplete = "complete"
	StateGapped   = "gapped"
	StateMissing  = "missing"
)

// The inputs a package names. ReactionAttempts and NotificationDelivery are
// always missing: no file holds a failed or unknown reaction or whether a
// notice reached its recipient.
const (
	InputFindings         = "findings"
	InputDetectorFindings = "detector_findings"
	InputReviews          = "reviews"
	InputTrail            = "trail"
	InputCoverage         = "coverage"
	InputStops            = "stops"
	InputCheckpoints      = "checkpoints"
	InputReactionAttempts = "reaction_attempts"
	InputNotification     = "notification_delivery"
)

// NotVerified is what a package says of every checkpoint it lists.
const NotVerified = "not verified"

// The record types of a package's lines.
const (
	typeHeader      = "header"
	typeInput       = "input"
	typeGroup       = "group"
	typeFinding     = "finding"
	typeReview      = "review"
	typeEvent       = "event"
	typeCoverageGap = "coverage_gap"
	typeStop        = "stop"
	typeCovered     = "covered"
	typeLift        = "lift"
	typeCheckpoint  = "checkpoint"
	typeRequirement = "requirement"
	typeTrailer     = "trailer"
)

// Scope is what a package is about: exactly one of a finding, a group as
// the reviews define one, or a run.
type Scope struct {
	FindingID string `json:"finding_id,omitempty"`
	GroupID   string `json:"group_id,omitempty"`
	RunID     string `json:"run_id,omitempty"`
}

// Header is a package's first line.
type Header struct {
	Type      string `json:"type"`
	Kind      string `json:"kind"`
	TenantID  string `json:"tenant_id"`
	ProjectID string `json:"project_id"`
	Scope     Scope  `json:"scope"`
	PresetID  string `json:"preset_id,omitempty"`
}

// InputRecord is one input and its state: its gaps when gapped, why it is
// missing when missing. ID is what a record names as the input it is from.
type InputRecord struct {
	Type  string   `json:"type"`
	ID    string   `json:"id"`
	Input string   `json:"input"`
	File  string   `json:"file,omitempty"`
	State string   `json:"state"`
	Gaps  []string `json:"gaps,omitempty"`
	Why   string   `json:"why,omitempty"`
}

// Member is one finding a group holds and the verdict its last record gave.
type Member struct {
	FindingID string `json:"finding_id"`
	Verdict   string `json:"verdict"`
}

// GroupRecord is the group a group scope names, as the findings form it.
type GroupRecord struct {
	Type          string   `json:"type"`
	GroupID       string   `json:"group_id"`
	By            string   `json:"by"`
	Members       []Member `json:"members"`
	MembersDigest string   `json:"members_digest"`
}

// Procedure is the procedure a finding was judged against, by version and
// digest.
type Procedure struct {
	ProcedureID string `json:"procedure_id"`
	Version     string `json:"version"`
	Digest      string `json:"digest"`
}

// RulePack is the rule pack a detector's finding names.
type RulePack struct {
	PackID  string `json:"pack_id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// Detector is the detector a finding came from, by version and descriptor
// digest.
type Detector struct {
	DetectorID       string    `json:"detector_id"`
	Version          string    `json:"version"`
	DescriptorDigest string    `json:"descriptor_digest"`
	RulePack         *RulePack `json:"rule_pack,omitempty"`
}

// Ref is what correlates a finding with what it cites: a trail event or an
// observation.
type Ref struct {
	EventID       string `json:"event_id,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
	RunID         string `json:"run_id,omitempty"`
	SourceID      string `json:"source_id,omitempty"`
	ObservationID string `json:"observation_id,omitempty"`
}

// FindingRecord is one finding record of a findings log. Source is the
// finding's source trust; Refs and RefsLeftOut its correlation basis.
type FindingRecord struct {
	Type               string     `json:"type"`
	From               string     `json:"from"`
	FindingID          string     `json:"finding_id"`
	RuleID             string     `json:"rule_id,omitempty"`
	RuleVersion        string     `json:"rule_version,omitempty"`
	Verdict            string     `json:"verdict"`
	Severity           string     `json:"severity"`
	Source             string     `json:"source"`
	ConfidencePermille *uint32    `json:"confidence_permille,omitempty"`
	Escalation         string     `json:"escalation"`
	RunID              string     `json:"run_id,omitempty"`
	RequestID          string     `json:"request_id,omitempty"`
	SupervisedRunID    string     `json:"supervised_run_id,omitempty"`
	Procedure          *Procedure `json:"procedure,omitempty"`
	Detector           *Detector  `json:"detector,omitempty"`
	Refs               []Ref      `json:"refs"`
	RefsLeftOut        uint64     `json:"refs_left_out"`
}

// ReviewTarget is a review's target: a finding and the verdict it saw, or a
// group and the members it bound.
type ReviewTarget struct {
	FindingID     string   `json:"finding_id,omitempty"`
	Verdict       string   `json:"verdict,omitempty"`
	GroupID       string   `json:"group_id,omitempty"`
	By            string   `json:"by,omitempty"`
	Members       []Member `json:"members,omitempty"`
	MembersDigest string   `json:"members_digest,omitempty"`
}

// Roster is the roster authority a review's line names, as written: the
// export verifies neither its signature, which is not carried, nor the grant.
type Roster struct {
	Issuer       string `json:"issuer"`
	Subject      string `json:"subject"`
	KeyID        string `json:"key_id"`
	RosterSerial int64  `json:"roster_serial"`
	RosterDigest string `json:"roster_digest"`
}

// ReviewRecord is one review of the reviews log, as its line holds it, with
// the log's id and the line's digest. Authority "claim" is an author nobody
// authenticated, and "roster" one the line says a roster vouched for.
type ReviewRecord struct {
	Type        string       `json:"type"`
	From        string       `json:"from"`
	Target      ReviewTarget `json:"target"`
	State       string       `json:"state"`
	Disposition string       `json:"disposition,omitempty"`
	Revision    int64        `json:"revision"`
	ReviewedAt  string       `json:"reviewed_at"`
	Author      string       `json:"author"`
	Authority   string       `json:"authority"`
	Roster      *Roster      `json:"roster,omitempty"`
	Note        string       `json:"note,omitempty"`
	LogID       string       `json:"log_id"`
	LineDigest  string       `json:"line_digest"`
}

// DecisionRef is the members of a decision event a package carries; the
// payloads of the other kinds have a Ref of their own.
type DecisionRef struct {
	DecisionID         string   `json:"decision_id"`
	ActionDigest       string   `json:"action_digest,omitempty"`
	PolicyBundleDigest string   `json:"policy_bundle_digest,omitempty"`
	PolicyRuleIDs      []string `json:"policy_rule_ids,omitempty"`
	Verdict            string   `json:"verdict"`
	ReasonCodes        []string `json:"reason_codes,omitempty"`
	EnforcementMode    string   `json:"enforcement_mode"`
}

// ApprovalRef is the members of an approval event a package carries.
type ApprovalRef struct {
	ApprovalID         string `json:"approval_id"`
	ActionDigest       string `json:"action_digest,omitempty"`
	PolicyBundleDigest string `json:"policy_bundle_digest,omitempty"`
	State              string `json:"state"`
	ExpiresAt          string `json:"expires_at,omitempty"`
}

// ResultRef is the members of a result event a package carries.
type ResultRef struct {
	ExecutionID          string `json:"execution_id,omitempty"`
	Status               string `json:"status"`
	ExecutedActionDigest string `json:"executed_action_digest,omitempty"`
}

// FindingRef is the members of a finding event a package carries.
type FindingRef struct {
	FindingID   string `json:"finding_id"`
	RuleID      string `json:"rule_id,omitempty"`
	RuleVersion string `json:"rule_version,omitempty"`
	Verdict     string `json:"verdict"`
}

// PolicyRef is the members of a policy event a package carries.
type PolicyRef struct {
	BundleID string `json:"bundle_id"`
	Version  string `json:"version"`
	Digest   string `json:"digest"`
}

// EventRecord is one trail event that names the scope: its ids and kind,
// and of its payload only the references above. A proposal's envelope, an
// approval's reason and a result's preview are never carried.
type EventRecord struct {
	Type       string       `json:"type"`
	From       string       `json:"from"`
	EventID    string       `json:"event_id"`
	Kind       string       `json:"kind"`
	RequestID  string       `json:"request_id,omitempty"`
	RunID      string       `json:"run_id,omitempty"`
	OccurredAt string       `json:"occurred_at,omitempty"`
	Decision   *DecisionRef `json:"decision,omitempty"`
	Approval   *ApprovalRef `json:"approval,omitempty"`
	Result     *ResultRef   `json:"result,omitempty"`
	Finding    *FindingRef  `json:"finding,omitempty"`
	Policy     *PolicyRef   `json:"policy,omitempty"`
}

// CoverageGapRecord is one row of the coverage lines that is a gap.
type CoverageGapRecord struct {
	Type   string `json:"type"`
	From   string `json:"from"`
	Row    string `json:"row"`
	Item   string `json:"item,omitempty"`
	State  string `json:"state,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// StopRecord is a stop line of the stop list that names the scope.
type StopRecord struct {
	Type             string `json:"type"`
	From             string `json:"from"`
	Line             int64  `json:"line"`
	EntryID          string `json:"entry_id"`
	FindingID        string `json:"finding_id"`
	RunID            string `json:"run_id"`
	Scope            string `json:"scope"`
	Subject          string `json:"subject"`
	ProcedureID      string `json:"procedure_id"`
	ProcedureVersion string `json:"procedure_version"`
	ProcedureDigest  string `json:"procedure_digest"`
	RuleID           string `json:"rule_id"`
	RuleVersion      string `json:"rule_version"`
	CreatedAt        string `json:"created_at"`
	ExpiresAt        string `json:"expires_at"`
}

// CoveredRecord is a covered line: a finding about a run a stop already
// named, which is no stop of its own.
type CoveredRecord struct {
	Type      string `json:"type"`
	From      string `json:"from"`
	Line      int64  `json:"line"`
	FindingID string `json:"finding_id"`
	RunID     string `json:"run_id"`
	Scope     string `json:"scope"`
	Subject   string `json:"subject"`
	CreatedAt string `json:"created_at"`
}

// LiftRecord is a lift line that ends a stop the package holds, or names
// the scope's run; its signed envelope is not carried.
type LiftRecord struct {
	Type        string `json:"type"`
	From        string `json:"from"`
	Line        int64  `json:"line"`
	Scope       string `json:"scope"`
	Subject     string `json:"subject"`
	ThroughLine int64  `json:"through_line"`
}

// CheckpointRecord is one checkpoint of the checkpoint log, its signature
// never checked here, so Verification is always NotVerified.
type CheckpointRecord struct {
	Type         string `json:"type"`
	From         string `json:"from"`
	PlaneID      string `json:"plane_id"`
	Sequence     uint64 `json:"sequence"`
	Digest       string `json:"digest"`
	Verification string `json:"verification"`
}

// RecordRef names one record of the package a requirement found.
type RecordRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	From string `json:"from"`
}

// RequirementRecord is what a preset's requirement found: the records of
// the kinds it names, the inputs of those kinds missing or gapped, and the
// scope. It states no verdict.
type RequirementRecord struct {
	Type          string      `json:"type"`
	RequirementID string      `json:"requirement_id"`
	Title         string      `json:"title"`
	RecordKinds   []string    `json:"record_kinds"`
	Records       []RecordRef `json:"records"`
	InputsMissing []string    `json:"inputs_missing"`
	InputsGapped  []string    `json:"inputs_gapped"`
	Scope         Scope       `json:"scope"`
}

// Counts is what a trailer counts, one member per record type.
type Counts struct {
	Inputs       int `json:"inputs"`
	Groups       int `json:"groups"`
	Findings     int `json:"findings"`
	Reviews      int `json:"reviews"`
	Events       int `json:"events"`
	CoverageGaps int `json:"coverage_gaps"`
	Stops        int `json:"stops"`
	Covered      int `json:"covered"`
	Lifts        int `json:"lifts"`
	Checkpoints  int `json:"checkpoints"`
	Requirements int `json:"requirements"`
}

// Trailer is a package's last line.
type Trailer struct {
	Type   string `json:"type"`
	Counts Counts `json:"counts"`
}

// Package is a package's records by type, in the order they are written.
type Package struct {
	Header       Header
	Inputs       []InputRecord
	Groups       []GroupRecord
	Findings     []FindingRecord
	Reviews      []ReviewRecord
	Events       []EventRecord
	CoverageGaps []CoverageGapRecord
	Stops        []StopRecord
	Covered      []CoveredRecord
	Lifts        []LiftRecord
	Checkpoints  []CheckpointRecord
	Requirements []RequirementRecord
}

func (p *Package) counts() Counts {
	return Counts{Inputs: len(p.Inputs), Groups: len(p.Groups), Findings: len(p.Findings), Reviews: len(p.Reviews),
		Events: len(p.Events), CoverageGaps: len(p.CoverageGaps), Stops: len(p.Stops), Covered: len(p.Covered),
		Lifts: len(p.Lifts), Checkpoints: len(p.Checkpoints), Requirements: len(p.Requirements)}
}

// Digest is "sha256:" and the hex SHA-256 of a package's bytes. It names
// the bytes and proves nothing of who wrote them: it is no tamper evidence.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
