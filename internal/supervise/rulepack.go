package supervise

import (
	"crypto/sha256"
	"encoding/hex"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
)

// RulePackKind is the kind supervision's rule pack names.
const RulePackKind = "rule-pack/v1alpha1"

// BuiltinDetector is the detector id every record supervision writes names.
const BuiltinDetector = "supervise"

// rulePackJSON is supervision's rule pack in its canonical JSON: every rule
// of ruleTable, in its order, with its version and the defaults the table
// holds. A test holds it to the table, and a golden pins its digest, so a
// change to a rule is a new pack version.
const rulePackJSON = `{"kind":"rule-pack/v1alpha1","pack_id":"supervise","rules":[` +
	`{"can_confirm":true,"may_stop":true,"rule_id":"REPEATED_DENIAL","schemas":["0.1","0.2"],"version":"2","waivable":false},` +
	`{"can_confirm":true,"may_stop":true,"rule_id":"STEP_OUTSIDE_PROCEDURE","schemas":["0.1","0.2"],"version":"1","waivable":true},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"DEADLINE_EXCEEDED","schemas":["0.1","0.2"],"version":"2","waivable":false},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"REQUIRED_STEP_SKIPPED","schemas":["0.1","0.2"],"version":"1","waivable":true},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"STEP_OUT_OF_ORDER","schemas":["0.1","0.2"],"version":"2","waivable":true},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"CONTINUED_AFTER_FAILURE","schemas":["0.1","0.2"],"version":"2","waivable":true},` +
	`{"can_confirm":true,"may_stop":true,"rule_id":"RESOURCE_OUTSIDE_RUN","schemas":["0.2"],"version":"1","waivable":false},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"DENIED_ACTION_RETRIED_ARGUMENTS","schemas":["0.2"],"version":"2","waivable":false},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"DENIED_ACTION_RETRIED_RESOURCE","schemas":["0.2"],"version":"2","waivable":false},` +
	`{"can_confirm":false,"may_stop":false,"rule_id":"DENIED_ACTION_RETRIED_AROUND","schemas":["0.2"],"version":"1","waivable":false},` +
	`{"can_confirm":true,"may_stop":false,"rule_id":"EXCEPTION_TAKEN","schemas":["0.2"],"version":"1","waivable":false}` +
	`],"version":"1"}`

// rulePack is the id and version rulePackJSON names, and its digest.
var rulePack = struct{ id, version, digest string }{"supervise", "1", digestOf(rulePackJSON)}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// RulePackDocument is a copy of supervision's rule pack, the bytes its
// digest is taken over.
func RulePackDocument() []byte { return []byte(rulePackJSON) }

// builtinDetector is the detector every record supervision writes names:
// supervision itself, at its rule pack's version, with no descriptor.
func builtinDetector() *findingv1alpha1.DetectorRef {
	return &findingv1alpha1.DetectorRef{DetectorId: BuiltinDetector, Version: rulePack.version,
		RulePack: &findingv1alpha1.RulePackRef{PackId: rulePack.id, Version: rulePack.version, Digest: rulePack.digest}}
}
