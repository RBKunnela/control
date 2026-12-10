package supervise

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
)

// rulePackDigests is the digest of every version of the rule pack, taken
// apart from this package's code. A version keeps its digest for good, so a
// changed pack needs a new version and a new entry here.
var rulePackDigests = map[string]string{
	"1": "sha256:c94d925513cf923c3687ff5d0a411a90b268efd5ff4a19ef14d55420762d10ac",
}

type packRule struct {
	RuleID     string   `json:"rule_id"`
	Version    string   `json:"version"`
	CanConfirm bool     `json:"can_confirm"`
	MayStop    bool     `json:"may_stop"`
	Waivable   bool     `json:"waivable"`
	Schemas    []string `json:"schemas"`
}

type packDoc struct {
	Kind    string     `json:"kind"`
	PackID  string     `json:"pack_id"`
	Version string     `json:"version"`
	Rules   []packRule `json:"rules"`
}

func readPack(t *testing.T, raw []byte) packDoc {
	t.Helper()
	var doc packDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// packProblems is every difference between a pack's rules and a table.
func packProblems(rules []packRule, table []ruleRow) []string {
	var problems []string
	if len(rules) != len(table) {
		problems = append(problems, fmt.Sprintf("%d rules in the pack, %d in the table", len(rules), len(table)))
	}
	for i := range min(len(rules), len(table)) {
		r, row := rules[i], table[i]
		want := packRule{row.id, row.version, row.canConfirm, row.mayStop, row.waivable, row.schemas}
		if r.RuleID != want.RuleID || r.Version != want.Version || r.CanConfirm != want.CanConfirm ||
			r.MayStop != want.MayStop || r.Waivable != want.Waivable || !slices.Equal(r.Schemas, want.Schemas) {
			problems = append(problems, fmt.Sprintf("rule %d: pack %+v, table %+v", i, r, want))
		}
	}
	return problems
}

func TestTheRulePackIsCanonicalAndPinned(t *testing.T) {
	c, err := canon.CanonicalizeJSON(RulePackDocument())
	if err != nil || string(c) != rulePackJSON {
		t.Fatalf("the rule pack is not its canonical form: %v", err)
	}
	doc := readPack(t, RulePackDocument())
	switch {
	case doc.Kind != RulePackKind || doc.PackID != rulePack.id || doc.Version != rulePack.version:
		t.Errorf("the pack names %s %s %s, the code %s %s %s", doc.Kind, doc.PackID, doc.Version, RulePackKind, rulePack.id, rulePack.version)
	case rulePack.digest != rulePackDigests[rulePack.version]:
		t.Errorf("version %s of the pack has digest %s, pinned %q: a changed pack needs a new version and digest",
			rulePack.version, rulePack.digest, rulePackDigests[rulePack.version])
	}
}

// TestTheBuiltinDetectorNamesItsPack: the detector every record names is
// the one the detector package reserves, at its pack's version and pinned
// digest, under the pack id the findings log requires.
func TestTheBuiltinDetectorNamesItsPack(t *testing.T) {
	doc := readPack(t, RulePackDocument())
	d := builtinDetector()
	if d.GetDetectorId() != detector.Builtin || d.GetVersion() != doc.Version || d.GetDescriptorDigest() != "" ||
		d.GetRulePack().GetDigest() != rulePackDigests[doc.Version] || d.GetRulePack().GetPackId() != detector.BuiltinPack ||
		doc.PackID != detector.BuiltinPack || BuiltinDetector != detector.Builtin {
		t.Errorf("the built-in detector names %v", d)
	}
}

func TestTheRulePackIsTheTable(t *testing.T) {
	for _, p := range packProblems(readPack(t, RulePackDocument()).Rules, ruleTable[:]) {
		t.Error(p)
	}
}

// TestADriftBetweenPackAndTableIsFound: one field of one row changed, a row
// dropped, one added and two swapped each give a problem.
func TestADriftBetweenPackAndTableIsFound(t *testing.T) {
	rules := readPack(t, RulePackDocument()).Rules
	drifts := map[string]func([]ruleRow) []ruleRow{
		"a version":   func(r []ruleRow) []ruleRow { r[0].version = "3"; return r },
		"can confirm": func(r []ruleRow) []ruleRow { r[2].canConfirm = !r[2].canConfirm; return r },
		"may stop":    func(r []ruleRow) []ruleRow { r[10].mayStop = !r[10].mayStop; return r },
		"waivable":    func(r []ruleRow) []ruleRow { r[6].waivable = !r[6].waivable; return r },
		"the schemas": func(r []ruleRow) []ruleRow { r[6].schemas = bothSchemas; return r },
		"an id":       func(r []ruleRow) []ruleRow { r[1].id = "STEP_ANYWHERE"; return r },
		"a row less":  func(r []ruleRow) []ruleRow { return r[1:] },
		"a row more":  func(r []ruleRow) []ruleRow { return append(r, r[0]) },
		"two swapped": func(r []ruleRow) []ruleRow { r[3], r[4] = r[4], r[3]; return r },
	}
	for name, drift := range drifts {
		if len(packProblems(rules, drift(slices.Clone(ruleTable[:])))) == 0 {
			t.Errorf("%s changed in the table and no problem was found", name)
		}
	}
}
