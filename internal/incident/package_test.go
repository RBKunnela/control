package incident_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/incident"
)

// allowed is every member a record of each type may carry, written out
// here so a member the code adds is refused.
var allowed = map[string][]string{
	"header": {"type", "kind", "tenant_id", "project_id", "scope", "scope.finding_id", "scope.group_id", "scope.run_id", "preset_id"},
	"input":  {"type", "id", "input", "file", "state", "gaps", "why"},
	"group":  {"type", "group_id", "by", "members", "members.finding_id", "members.verdict", "members_digest"},
	"finding": {"type", "from", "finding_id", "rule_id", "rule_version", "verdict", "severity", "source", "confidence_permille",
		"escalation", "run_id", "request_id", "supervised_run_id", "procedure", "procedure.procedure_id", "procedure.version",
		"procedure.digest", "detector", "detector.detector_id", "detector.version", "detector.descriptor_digest", "detector.rule_pack",
		"detector.rule_pack.pack_id", "detector.rule_pack.version", "detector.rule_pack.digest", "refs", "refs.event_id",
		"refs.request_id", "refs.run_id", "refs.source_id", "refs.observation_id", "refs_left_out"},
	"review": {"type", "from", "target", "target.finding_id", "target.verdict", "target.group_id", "target.by", "target.members",
		"target.members.finding_id", "target.members.verdict", "target.members_digest", "state", "disposition", "revision",
		"reviewed_at", "author", "authority", "roster", "roster.issuer", "roster.subject", "roster.key_id", "roster.roster_serial",
		"roster.roster_digest", "note", "log_id", "line_digest"},
	"event": {"type", "from", "event_id", "kind", "request_id", "run_id", "occurred_at", "decision", "decision.decision_id",
		"decision.action_digest", "decision.policy_bundle_digest", "decision.policy_rule_ids", "decision.verdict",
		"decision.reason_codes", "decision.enforcement_mode", "approval", "approval.approval_id", "approval.action_digest",
		"approval.policy_bundle_digest", "approval.state", "approval.expires_at", "result", "result.execution_id", "result.status",
		"result.executed_action_digest", "finding", "finding.finding_id", "finding.rule_id", "finding.rule_version",
		"finding.verdict", "policy", "policy.bundle_id", "policy.version", "policy.digest"},
	"coverage_gap": {"type", "from", "row", "item", "state", "reason"},
	"stop": {"type", "from", "line", "entry_id", "finding_id", "run_id", "scope", "subject", "procedure_id", "procedure_version",
		"procedure_digest", "rule_id", "rule_version", "created_at", "expires_at"},
	"covered":    {"type", "from", "line", "finding_id", "run_id", "scope", "subject", "created_at"},
	"lift":       {"type", "from", "line", "scope", "subject", "through_line"},
	"checkpoint": {"type", "from", "plane_id", "sequence", "digest", "verification"},
	"requirement": {"type", "requirement_id", "title", "record_kinds", "records", "records.type", "records.id", "records.from",
		"inputs_missing", "inputs_gapped", "scope", "scope.finding_id", "scope.group_id", "scope.run_id"},
	"trailer": {"type", "counts", "counts.inputs", "counts.groups", "counts.findings", "counts.reviews", "counts.events",
		"counts.coverage_gaps", "counts.stops", "counts.covered", "counts.lifts", "counts.checkpoints", "counts.requirements"},
}

// TestEveryMemberIsOneTheFormatAllows: over inputs with every member set,
// each line carries only members its type allows, and carries the
// references the package exists for.
func TestEveryMemberIsOneTheFormatAllows(t *testing.T) {
	in := fullInput()
	in.Preset = mustPreset(t, examplePreset)
	paths := memberPaths(t, mustExport(t, in))
	for typ, got := range paths {
		want, known := allowed[typ]
		if !known {
			t.Errorf("a line of type %q, which the format does not have", typ)
			continue
		}
		for _, p := range got {
			if !slices.Contains(want, p) {
				t.Errorf("a %s line carries %q, which the format does not allow", typ, p)
			}
		}
	}
	for typ, must := range map[string][]string{
		"finding": {"procedure.digest", "detector.rule_pack.digest", "refs.event_id", "refs.observation_id", "source", "verdict"},
		"event":   {"decision.reason_codes", "decision.policy_bundle_digest", "approval.approval_id", "result.status", "policy.digest", "finding.verdict"},
		"review":  {"state", "disposition", "revision", "note", "authority", "log_id", "line_digest"},
		"stop":    {"entry_id", "procedure_digest", "expires_at"},
		"lift":    {"through_line"},
		"input":   {"state", "why"},
	} {
		for _, p := range must {
			if !slices.Contains(paths[typ], p) {
				t.Errorf("no %s line carries %q; got %v", typ, p, paths[typ])
			}
		}
	}
}

// TestCapturedContentNeverReachesThePackage: with capture on, the trail
// holds the call's arguments, the result's preview and the approval's
// reason, and the findings and reviews hold text beyond the allowlist; none
// of it reaches the package, and the review's bounded note does.
func TestCapturedContentNeverReachesThePackage(t *testing.T) {
	in := fullInput()
	in.Scope = incident.Scope{RunID: runA}
	b := mustExport(t, in)
	if i := bytes.Index(b, []byte(canary)); i >= 0 {
		t.Errorf("the package carries captured content at byte %d:\n%s", i, b)
	}
	p := mustRead(t, b)
	if len(p.Events) < 6 || len(p.Findings) == 0 || len(p.Reviews) == 0 {
		t.Fatalf("the scope's records were not exported: %d events, %d findings, %d reviews", len(p.Events), len(p.Findings), len(p.Reviews))
	}
	if p.Reviews[0].Note != "seen by the on-call" {
		t.Errorf("the review's note %q, want the reviewer's own words", p.Reviews[0].Note)
	}
}

// TestAPackageReadsBackAsWritten: what Export writes, Read reads, record
// for record, and its digest names its bytes.
func TestAPackageReadsBackAsWritten(t *testing.T) {
	b := mustExport(t, fullInput())
	p := mustRead(t, b)
	wantHeaderAndF1(t, p)
	var ids []string
	for _, e := range p.Events {
		ids = append(ids, e.EventID)
	}
	if want := []string{"evt-f-1", "dec-f-1", "apr-f-1", "res-f-1", "fnd-f-1", "pol-f-1"}; !slices.Equal(ids, want) {
		t.Errorf("events %v, want %v: f-2's trail is out of the scope", ids, want)
	}
	if len(p.Reviews) != 1 || len(p.Stops) != 1 || p.Stops[0].FindingID != "f-1" || len(p.Lifts) != 1 || len(p.CoverageGaps) != 1 {
		t.Errorf("reviews %d, stops %+v, lifts %d, coverage gaps %d", len(p.Reviews), p.Stops, len(p.Lifts), len(p.CoverageGaps))
	}
	if len(p.Checkpoints) != 1 || p.Checkpoints[0].Verification != incident.NotVerified {
		t.Errorf("checkpoints %+v, want one, not verified", p.Checkpoints)
	}
	digestNamesBytes(t, b)
}

func wantHeaderAndF1(t *testing.T, p *incident.Package) {
	t.Helper()
	if p.Header.Kind != incident.Kind || p.Header.Scope.FindingID != "f-1" || p.Header.TenantID != tenant {
		t.Errorf("header %+v", p.Header)
	}
	if len(p.Findings) != 1 || p.Findings[0].FindingID != "f-1" || p.Findings[0].From != "findings-1" {
		t.Errorf("findings %+v, want f-1 alone", p.Findings)
	}
}

// digestNamesBytes: a second export of the same input is the same bytes
// with the same sha256 digest, and a byte more changes the digest.
func digestNamesBytes(t *testing.T, b []byte) {
	t.Helper()
	again := mustExport(t, fullInput())
	if !bytes.Equal(b, again) || incident.Digest(b) != incident.Digest(again) || !strings.HasPrefix(incident.Digest(b), "sha256:") {
		t.Errorf("two exports of one input differ, or the digest is not sha256: %s", incident.Digest(b))
	}
	if incident.Digest(append(bytes.Clone(b), ' ')) == incident.Digest(b) {
		t.Error("the digest does not change with the bytes")
	}
}
