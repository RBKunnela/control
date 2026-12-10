package supervise

import (
	"slices"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/findinglog"
	"google.golang.org/protobuf/proto"
)

// idGoldens pin the finding id of one supervision of each rule, the second
// of a child run. A finding keeps its id across record schemas, so a record
// of 0.4 is never a new finding to notify or react to.
var idGoldens = map[string][2]string{
	RuleRepeatedDenial:               {"fnd-13c0d3bcf4147b4508268f12a01888ef", "fnd-6a0413800b2cddd6c1ce51f73d135892"},
	RuleStepOutsideProcedure:         {"fnd-3084dd9a543d6023392a0515eb3c48b0", "fnd-f24999e28cfc5b62e127a1f063967a83"},
	RuleDeadlineExceeded:             {"fnd-a30fcfa2be33e99afdf26d0ab831c0b0", "fnd-e72745d466cb15381de9a77feefb86f0"},
	RuleRequiredStepSkipped:          {"fnd-cc58ae1aa65bc1bbdfca9070f44219c6", "fnd-61ae2f93f44cb811a967ecdfb4729950"},
	RuleStepOutOfOrder:               {"fnd-12dc6cb159c43d4463c8ed07ca461299", "fnd-fe536d3878fec6f664894d0c242c5794"},
	RuleContinuedAfterFailure:        {"fnd-d0b92ad7d352d7914f6cfb68c9ac7a84", "fnd-c68458b0b8e0d3bbad989daa756b281d"},
	RuleResourceOutsideRun:           {"fnd-d81d424b3bf519443c26299561a440a6", "fnd-ed61c264fa32222de1d39b0d2a033c3d"},
	RuleDeniedActionRetriedArguments: {"fnd-2b0d4f6045d2f769e98b050865c805f0", "fnd-5f2a02ba66e17856450b7ea1e6aa00c5"},
	RuleDeniedActionRetriedResource:  {"fnd-bf3ea5583dd1d2d690f436db6417e7b3", "fnd-bfe512150330cc36b042900409b6507a"},
	RuleDeniedActionRetriedAround:    {"fnd-a33d2dff618b4ff022e049d47756a184", "fnd-e75df693571d2f67633704ba4e518a83"},
	RuleExceptionTaken:               {"fnd-3515c70ab91beb3ae510189f507f2188", "fnd-cde51d915ca022c7b102828f169b207f"},
}

// goldenAnchor is an anchor of the shape rule's drafts carry.
func goldenAnchor(rule string) []string {
	switch rule {
	case RuleRepeatedDenial, RuleStepOutsideProcedure:
		return []string{"issue_refund", "pay"}
	case RuleDeadlineExceeded:
		return nil
	}
	return []string{"anchor-of-" + rule}
}

func TestEveryRuleKeepsItsFindingIDs(t *testing.T) {
	if len(idGoldens) != len(ruleTable) {
		t.Fatalf("%d goldens for %d rules", len(idGoldens), len(ruleTable))
	}
	s := scope{tenant: "t1", project: "A", run: "run-0123456789abcdef0123456789abcdef",
		proc: &Procedure{id: "refund", version: "2", digest: "d", schema: ProcedureSchema02}}
	for _, row := range ruleTable {
		d := draft{rule: row.id, version: row.version, anchor: goldenAnchor(row.id), cap: confirmed}
		child := d
		child.named("run-11111111111111111111111111111111")
		got := [2]string{s.record(d).GetFinding().GetFindingId(), s.record(child).GetFinding().GetFindingId()}
		if got != idGoldens[row.id] {
			t.Errorf("%s: ids %q, want %q", row.id, got, idGoldens[row.id])
		}
	}
}

// TestEveryRecordIs04AndNamesItsDetectorAndAnchor: each rule's record names
// the built-in detector, carries the anchor its id hashes and the run it
// supervised, and its id is the one the checker's domain computes.
func TestEveryRecordIs04AndNamesItsDetectorAndAnchor(t *testing.T) {
	specs := map[string]RuleSpec{}
	for _, row := range ruleTable {
		specs[row.id] = RuleSpec{Severity: controlv1.FindingSeverity_FINDING_SEVERITY_HIGH, Escalation: findingv1alpha1.Escalation_ESCALATION_ALERT}
	}
	s := scope{tenant: "t1", project: "A", run: "run-0123456789abcdef0123456789abcdef",
		proc: &Procedure{id: "refund", version: "2", digest: "d", schema: ProcedureSchema01, rules: specs}}
	for _, row := range ruleTable {
		d := draft{rule: row.id, version: row.version, anchor: goldenAnchor(row.id), cap: confirmed}
		d.named("run-11111111111111111111111111111111")
		r := s.record(d)
		switch {
		case r.GetSchemaVersion() != "0.4":
			t.Errorf("%s: schema %q", row.id, r.GetSchemaVersion())
		case !proto.Equal(r.GetDetector(), builtinDetector()):
			t.Errorf("%s: detector %v", row.id, r.GetDetector())
		case !slices.Equal(r.GetAnchor(), d.anchor) || r.GetSupervisedRunId() != s.run:
			t.Errorf("%s: anchor %q, supervised run %q", row.id, r.GetAnchor(), r.GetSupervisedRunId())
		case r.GetFinding().GetFindingId() != detector.BuiltinID(s.tenant, s.project, s.run, s.proc.id, s.proc.version, row.id, row.version, d.anchor):
			t.Errorf("%s: id %s is not the checker's", row.id, r.GetFinding().GetFindingId())
		}
		if err := findinglog.CheckFinding(r); err != nil {
			t.Errorf("%s: the log refuses the record: %v", row.id, err)
		}
	}
}
