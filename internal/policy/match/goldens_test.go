package match_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/core/delegation"
	"github.com/guardana/control/internal/policy/match"
	"github.com/guardana/control/internal/policy/rules"
	"github.com/guardana/control/pkg/contract"
)

// goldensFile pins, under agent-policy/v1alpha1, the matcher's outcome for
// every rule of every starter pack and every policy test case in the tree.
// To regenerate it, delete it and run
// `go test ./internal/policy/match -run TestTheMatcherKeepsItsGoldens`: the
// run writes it and fails, and a second run compares against it.
const goldensFile = "testdata/policy/goldens/agent-policy-v1alpha1.tsv"

// starterPacks are named, not listed, so a pack that goes missing fails.
var starterPacks = []string{"examples/starter-packs/read-only", "examples/starter-packs/approval-for-writes"}

// caseSets are the directories of policy test cases, and caseFiles the
// single cases kept elsewhere.
var (
	caseSets = []string{
		"examples/starter-packs/read-only/cases",
		"examples/starter-packs/approval-for-writes/cases",
		"cmd/" + brand.CLI + "/testdata/cases",
		"testdata/policy/fixtures",
		"testdata/policy/compare/cases",
	}
	caseFiles = []string{"testdata/formats/policy-test-case/read.json"}
)

func TestTheMatcherKeepsItsGoldens(t *testing.T) {
	root := goldenRoot(t)
	got := goldenLines(t, root)
	path := filepath.Join(root, goldensFile)
	want, err := os.ReadFile(path) //nolint:gosec // G304: the goldens file of this repository
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.WriteFile(path, []byte(strings.Join(got, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("%s was missing and is now written; read it, then run again", goldensFile)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range goldenDiff(strings.Split(strings.TrimSuffix(string(want), "\n"), "\n"), got) {
		t.Error(p)
	}
}

// goldenDiff names each line the goldens hold that the run did not give, and
// each the run gave that they do not hold.
func goldenDiff(want, got []string) []string {
	var problems []string
	for _, l := range want {
		if !slices.Contains(got, l) {
			problems = append(problems, "pinned, and no longer the outcome: "+l)
		}
	}
	for _, l := range got {
		if !slices.Contains(want, l) {
			problems = append(problems, "the outcome, and not pinned: "+l)
		}
	}
	return problems
}

// goldenLines evaluates every case: each case under its own document, and
// each starter pack's case also under the pack's policy.json. A line is the
// case, the document, the rule, its outcome and the verdict the document's
// rules combine to, with and without the indeterminate ones; or the case,
// the document and why the matcher never ran.
func goldenLines(t *testing.T, root string) []string {
	t.Helper()
	files := slices.Clone(caseFiles)
	for _, set := range caseSets {
		names, err := filepath.Glob(filepath.Join(root, set, "*.json"))
		if err != nil || len(names) == 0 {
			t.Fatalf("%s holds no case: %v", set, err)
		}
		for _, n := range names {
			rel, err := filepath.Rel(root, n)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, filepath.ToSlash(rel))
		}
	}
	var lines []string
	for _, f := range files {
		c := readGoldenCase(t, filepath.Join(root, f))
		lines = append(lines, outcomes(f, "document", c.Document, c)...)
		for _, pack := range starterPacks {
			if strings.HasPrefix(f, pack+"/") {
				doc, err := os.ReadFile(filepath.Join(root, pack, "policy.json")) //nolint:gosec // G304: a starter pack of this repository
				if err != nil {
					t.Fatal(err)
				}
				lines = append(lines, outcomes(f, pack+"/policy.json", doc, c)...)
			}
		}
	}
	slices.Sort(lines)
	return lines
}

// goldenCase is what the matcher reads of a policy test case; the reading of
// the whole case is the policy command's.
type goldenCase struct {
	Document json.RawMessage `json:"document"`
	Envelope json.RawMessage `json:"envelope"`
	Flow     struct {
		Untrusted bool   `json:"untrusted"`
		Floor     string `json:"floor"`
	} `json:"flow"`
	External  *string `json:"external"`
	DecidedAt string  `json:"decided_at"`
}

func readGoldenCase(t *testing.T, path string) goldenCase {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a case of this repository
	if err != nil {
		t.Fatal(err)
	}
	var c goldenCase
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return c
}

// outcomes is how each rule of doc reads the case's call, with the inputs the
// kernel hands the matcher: the case's flow and external answer, and the
// delegation its chain grants at the decision time, none when refused.
func outcomes(name, source string, doc []byte, c goldenCase) []string {
	at := name + "\t" + source
	parsed, _, err := rules.Parse(doc)
	if err != nil {
		return []string{at + "\t-\tdocument refused"}
	}
	program, err := match.Compile(parsed)
	if err != nil {
		return []string{at + "\t-\tdocument refused"}
	}
	env, err := contract.DecodeJSON(c.Envelope)
	if err != nil {
		return []string{at + "\t-\tenvelope refused"}
	}
	now, err := time.Parse(time.RFC3339Nano, c.DecidedAt)
	if err != nil {
		return []string{at + "\t-\tdecision time refused"}
	}
	floor, known := controlv1.Sensitivity_value["SENSITIVITY_"+c.Flow.Floor]
	if !known {
		return []string{at + "\t-\tflow refused"}
	}
	in := match.Inputs{
		Flow:     contract.NewFlowState(c.Flow.Untrusted, controlv1.Sensitivity(floor)),
		External: externalInput(c.External),
	}
	if effective, err := delegation.Check(env.GetDelegation(), now); err == nil {
		in.Delegated, in.Scopes = effective.Delegated, effective.Scopes
	}
	result, traces := program.Explain(env, in)
	if traces == nil {
		return []string{at + "\t-\tnot evaluated"}
	}
	verdict := fmt.Sprintf("verdict %s\tdeterminate %s", verdictName(result.Verdict), verdictName(result.Determinate))
	out := make([]string, 0, len(traces))
	for _, tr := range traces {
		out = append(out, fmt.Sprintf("%s\t%s\t%s\t%s", at, tr.ID, valueName(tr.Value), verdict))
	}
	return out
}

// externalInput is the answer as the external constraint reads it: an
// answer allows or denies, and every other state, or none, is unknown.
func externalInput(name *string) match.External {
	switch {
	case name == nil:
		return match.ExternalUnknown
	case *name == "allowed":
		return match.ExternalAllows
	case *name == "denied", *name == "denied_with_obligations":
		return match.ExternalDenies
	}
	return match.ExternalUnknown
}

func verdictName(v controlv1.Verdict) string {
	return strings.TrimPrefix(v.String(), "VERDICT_")
}

func valueName(v match.Value) string {
	switch v {
	case match.ValueYes:
		return "match"
	case match.ValueNo:
		return "no match"
	}
	return "unknown"
}

func goldenRoot(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller to find the repository from")
	}
	return filepath.Join(filepath.Dir(self), "..", "..", "..")
}

// The comparison names a changed, a lost and an added outcome.
func TestTheGoldensComparisonNamesEachDifference(t *testing.T) {
	want := []string{"a\tdocument\tr1\tmatch", "a\tdocument\tr2\tno match"}
	for name, c := range map[string]struct {
		got  []string
		want []string
	}{
		"a changed outcome": {[]string{"a\tdocument\tr1\tunknown", "a\tdocument\tr2\tno match"},
			[]string{"pinned, and no longer the outcome: a\tdocument\tr1\tmatch", "the outcome, and not pinned: a\tdocument\tr1\tunknown"}},
		"a rule gone":  {[]string{"a\tdocument\tr2\tno match"}, []string{"pinned, and no longer the outcome: a\tdocument\tr1\tmatch"}},
		"a rule added": {append(slices.Clone(want), "a\tdocument\tr3\tmatch"), []string{"the outcome, and not pinned: a\tdocument\tr3\tmatch"}},
		"no change":    {slices.Clone(want), nil},
	} {
		if p := goldenDiff(want, c.got); !slices.Equal(p, c.want) {
			t.Errorf("%s: %q, want %q", name, p, c.want)
		}
	}
}
