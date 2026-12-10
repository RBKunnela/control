package incident_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/reviewlog/review"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	tenant  = "acme"
	project = "orders"
	runA    = "run-0123456789abcdef0123456789abcdef"
	runB    = "run-fedcba9876543210fedcba9876543210"
	// canary marks content a package must never carry: what capture puts in
	// a trail and what a finding or review holds beyond the allowlist.
	canary = "CANARY"
)

var when = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// finding is a finding record of the scope's project about run, citing
// event evt-<id> of request req-<id>, with every member set, those beyond
// the allowlist to the canary.
func finding(id, run string, verdict controlv1.FindingVerdict) *findingv1alpha1.Record {
	c := uint32(900)
	return &findingv1alpha1.Record{Record: &findingv1alpha1.Record_FindingRecord{FindingRecord: &findingv1alpha1.FindingRecord{
		SchemaVersion: "0.4", TenantId: tenant, ProjectId: project,
		Procedure:  &findingv1alpha1.ProcedureRef{ProcedureId: "refunds", Version: "3", Digest: "sha256:aa"},
		Escalation: findingv1alpha1.Escalation_ESCALATION_ALERT,
		Refs: []*findingv1alpha1.Reference{
			{Ref: &findingv1alpha1.Reference_Event{Event: &findingv1alpha1.EventRef{EventId: "evt-" + id, RequestId: "req-" + id, RunId: run}}},
			{Ref: &findingv1alpha1.Reference_Observation{Observation: &findingv1alpha1.ObservationRef{SourceId: "src-1", ObservationId: "obs-" + id}}},
		},
		Finding: &controlv1.Finding{FindingId: id, RuleId: "R1", RuleVersion: "1", Severity: controlv1.FindingSeverity_FINDING_SEVERITY_HIGH,
			Verdict: verdict, RequestId: "req-" + id, RunId: run, EvidenceRefs: []string{canary + "-evidence"},
			FrameworkMappings: []string{canary + "-mapping"}, RecommendedAction: canary + "-recommended",
			Source: controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC, ConfidencePermille: &c},
		RefsLeftOut: 2,
		Detector: &findingv1alpha1.DetectorRef{DetectorId: "acme-scan", Version: "1", DescriptorDigest: "sha256:dd",
			RulePack: &findingv1alpha1.RulePackRef{PackId: "pack", Version: "7", Digest: "sha256:ee"}},
		Anchor:          []string{canary + "-anchor"},
		SupervisedRunId: run,
	}}}
}

func confirmed(id, run string) *findingv1alpha1.Record {
	return finding(id, run, controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED)
}

func report() *findingv1alpha1.Record {
	return &findingv1alpha1.Record{Record: &findingv1alpha1.Record_SuperviseReport{SuperviseReport: &findingv1alpha1.SuperviseReport{
		SchemaVersion: "0.4", TenantId: tenant, ProjectId: project, RunId: runA}}}
}

func ts() *timestamppb.Timestamp { return timestamppb.New(when) }

// events are the trail of request req-<id> of run, captured whole: a
// proposal whose envelope holds the call's arguments, a decision with
// obligations, an approval with its reason, a result with its preview, the
// raising of the finding, and a policy reload.
func events(id, run string) []*controlv1.Event {
	ev := func(n string, kind controlv1.EventKind) *controlv1.Event {
		return &controlv1.Event{EventId: n, Kind: kind, RequestId: "req-" + id, RunId: run, TenantId: tenant, ProjectId: project,
			OccurredAt: ts(), SchemaVersion: "1.0"}
	}
	proposed := ev("evt-"+id, controlv1.EventKind_EVENT_KIND_ACTION_PROPOSED)
	proposed.Payload = &controlv1.Event_Proposed{Proposed: &controlv1.ActionEnvelope{RequestId: "req-" + id, TenantId: tenant,
		Action:    &controlv1.Action{Kind: "tool", Name: canary + "-tool"},
		Arguments: &controlv1.Arguments{CanonicalHash: canary + "-hash", RedactedPreview: canary + "-arguments"}}}
	decided := ev("dec-"+id, controlv1.EventKind_EVENT_KIND_POLICY_DECIDED)
	decided.Payload = &controlv1.Event_Decision{Decision: &controlv1.Decision{DecisionId: "d-" + id, ActionDigest: "sha256:ad",
		PolicyBundleDigest: "sha256:pb", PolicyRuleIds: []string{"rule-1"}, Verdict: controlv1.Verdict_VERDICT_DENY,
		ReasonCodes: []string{"DENY_RULE"}, PdpInstance: canary + "-pdp",
		Obligations: []*controlv1.Obligation{{Type: "notify", Params: map[string]string{"to": canary + "-obligation"}}}}}
	approved := ev("apr-"+id, controlv1.EventKind_EVENT_KIND_APPROVAL_DECIDED)
	approved.Payload = &controlv1.Event_Approval{Approval: &controlv1.Approval{ApprovalId: "a-" + id, ActionDigest: "sha256:ad",
		State: controlv1.ApprovalState_APPROVAL_STATE_REJECTED, ApproverId: canary + "-approver", Reason: canary + "-reason", ExpiresAt: ts()}}
	result := ev("res-"+id, controlv1.EventKind_EVENT_KIND_ACTION_FAILED)
	result.Payload = &controlv1.Event_Result{Result: &controlv1.ActionResult{ExecutionId: "x-" + id, Status: controlv1.ResultStatus_RESULT_STATUS_FAILURE,
		RedactedResultPreview: canary + "-result", ResultHash: canary + "-result-hash", ToolProtocolStatus: canary + "-status",
		SideEffectConfirmation: canary + "-side-effect", ExecutedActionDigest: "sha256:ad"}}
	raised := ev("fnd-"+id, controlv1.EventKind_EVENT_KIND_FINDING_RAISED)
	raised.Payload = &controlv1.Event_Finding{Finding: &controlv1.Finding{FindingId: id, RuleId: "R1", RuleVersion: "1",
		Verdict: controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED, RecommendedAction: canary + "-recommended"}}
	reloaded := ev("pol-"+id, controlv1.EventKind_EVENT_KIND_POLICY_RELOADED)
	reloaded.RequestId, reloaded.RunId = "", ""
	reloaded.Payload = &controlv1.Event_Policy{Policy: &controlv1.PolicyBundleRef{BundleId: "orders", Version: "4", Digest: "sha256:po"}}
	return []*controlv1.Event{proposed, decided, approved, result, raised, reloaded}
}

// reviewOf is a claimed review of finding id at revision rev, with a note.
func reviewOf(id string, rev int64) review.Line {
	return review.Line{Body: []byte(canary + "-body"), Review: review.Review{Tenant: tenant, Project: project,
		Target: review.Target{FindingID: id, Verdict: "FINDING_VERDICT_CONFIRMED"}, State: review.StateClosed,
		Disposition: review.DispositionFalsePositive, Note: "seen by the on-call", Author: "alice", Revision: rev, ReviewedAt: when},
		Authority: review.Authority{Kind: review.AuthorityClaim, Signature: []byte(canary + "-signature")},
		Digest:    "sha256:line-of-" + id}
}

func stop(line int64, findingID, run string) incident.StopLine {
	return incident.StopLine{Line: line, Kind: incident.StopKindStop, TenantID: tenant, ProjectID: project, EntryID: "stp-" + findingID,
		FindingID: findingID, RunID: run, Scope: "run", Subject: run, ProcedureID: "refunds", ProcedureVersion: "3", ProcedureDigest: "sha256:aa",
		RuleID: "R1", RuleVersion: "1", CreatedAt: "2026-12-01T10:00:00Z", ExpiresAt: "2026-12-02T10:00:00Z"}
}

func covered(line int64, findingID, run string) incident.StopLine {
	return incident.StopLine{Line: line, Kind: incident.StopKindCovered, TenantID: tenant, ProjectID: project, FindingID: findingID,
		RunID: run, Scope: "run", Subject: run, CreatedAt: "2026-12-01T10:00:00Z"}
}

func lift(line int64, run string, through int64) incident.StopLine {
	return incident.StopLine{Line: line, Kind: incident.StopKindLift, RunID: run, Scope: "run", Subject: run, ThroughLine: through}
}

// fullInput names every input, each complete, about finding f-1 of run A,
// beside finding f-2 of run B that is out of the scope.
func fullInput() incident.Input {
	return incident.Input{
		Tenant: tenant, Project: project, Scope: incident.Scope{FindingID: "f-1"},
		Findings: []incident.FindingsLog{{Origin: incident.Origin{File: "findings"},
			Records: []*findingv1alpha1.Record{report(), confirmed("f-1", runA), confirmed("f-2", runB)}}},
		Reviews: &incident.ReviewsLog{Origin: incident.Origin{File: "reviews"}, Tenant: tenant, Project: project, LogID: "log-of-reviews",
			Lines: []review.Line{reviewOf("f-1", 1), reviewOf("f-2", 1)}},
		Trail: &incident.Trail{Origin: incident.Origin{File: "trail.jsonl"}, Whole: true, Events: append(events("f-1", runA), events("f-2", runB)[:5]...)},
		Coverage: &incident.Coverage{Origin: incident.Origin{File: "coverage.jsonl"}, Rows: []incident.CoverageRow{
			{Row: "path", Item: "orders.refund", State: "not_covered", Reason: "no plane classifies it", Gap: true},
			{Row: "path", Item: "orders.read", State: "enforced", Reason: "planes p"}}},
		Stops: &incident.StopList{Origin: incident.Origin{File: "stops"}, Lines: []incident.StopLine{
			stop(2, "f-1", runA), stop(3, "f-2", runB), lift(4, runA, 2)}},
		Checkpoints: &incident.Checkpoints{Origin: incident.Origin{File: "spool"}, Entries: []incident.Checkpoint{
			{Plane: "plane-1", Tenant: tenant, Project: project, Sequence: 1, Digest: "sha256:c1"}}},
	}
}

func mustExport(t *testing.T, in incident.Input) []byte {
	t.Helper()
	b, err := incident.Export(in, incident.Limits{})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	return b
}

func mustRead(t *testing.T, b []byte) *incident.Package {
	t.Helper()
	p, err := incident.Read(b)
	if err != nil {
		t.Fatalf("Read: %v\n%s", err, b)
	}
	return p
}

// memberPaths is every member name of every line of b, under the line's
// type, dotted from the record down.
func memberPaths(t *testing.T, b []byte) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		typ, _ := m["type"].(string)
		seen := map[string]bool{}
		walkMembers("", m, seen)
		for p := range seen {
			out[typ] = append(out[typ], p)
		}
		sort.Strings(out[typ])
	}
	return out
}

func walkMembers(prefix string, v any, seen map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			seen[prefix+k] = true
			walkMembers(prefix+k+".", child, seen)
		}
	case []any:
		for _, child := range x {
			walkMembers(prefix, child, seen)
		}
	}
}
