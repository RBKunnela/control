package review_test

import (
	"errors"
	"testing"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/reviewlog/review"
)

// The goldens were computed outside Go, from the stated construction: each
// part after its length as eight big-endian bytes, under its domain.
func TestGroupIDsAndDigestsMatchTheirGoldens(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{review.GroupID(review.ByRule, "acme", "orders", []string{"supervise", "repeated_denial", "1"}), "grp-87397cd2a7381a600aca4a0b9af46199"},
		{review.GroupID(review.ByRun, "acme", "orders", []string{"run-1"}), "grp-e1d8c4eed7d9e7d3945975acf37b3b87"},
		{review.GroupID(review.ByResource, "acme", "orders", []string{"acme-scan", "req-1"}), "grp-10312384b67e4aa0992cfbd7c725bf2f"},
		{review.MembersDigest([]string{"fnd-b", "fnd-a", "fnd-a"}), "sha256:1e68ee680802b143c822e020be16e6e4dc84bd2d32c44b8db02600a4f62a399d"},
		{review.MembersDigest([]string{"fnd-a", "fnd-b", "fnd-c"}), "sha256:c85006ee46eeefb257e24ff1d3b45bf026114b80fd7cf6d7f6282f20f8a23aa8"},
	} {
		if c.got != c.want {
			t.Errorf("= %s, want %s", c.got, c.want)
		}
	}
}

func TestTheBuiltinDetectorIsTheDetectorPackagesOwn(t *testing.T) {
	if review.BuiltinDetector != detector.Builtin {
		t.Fatalf("BuiltinDetector = %q, internal/detector names %q", review.BuiltinDetector, detector.Builtin)
	}
}

// TestALaterMemberChangesTheDigest: the digest of a group with one more
// member is not the group's digest, so a review bound to the first does not
// cover the second.
func TestALaterMemberChangesTheDigest(t *testing.T) {
	if review.MembersDigest([]string{"fnd-a", "fnd-b"}) == review.MembersDigest([]string{"fnd-a", "fnd-b", "fnd-c"}) {
		t.Fatal("a third member left the digest as it was")
	}
	if review.GroupID(review.ByRule, "acme", "orders", []string{"supervise", "r", "1"}) == review.GroupID(review.ByRule, "acme", "other", []string{"supervise", "r", "1"}) {
		t.Fatal("two projects' groups of one key have one id")
	}
}

func finding(id, rule, run string, verdict controlv1.FindingVerdict, anchor ...string) *findingv1alpha1.FindingRecord {
	return &findingv1alpha1.FindingRecord{TenantId: "acme", ProjectId: "orders", Anchor: anchor,
		Procedure: &findingv1alpha1.ProcedureRef{ProcedureId: "refund", Version: "2"},
		Finding:   &controlv1.Finding{FindingId: id, RuleId: rule, RuleVersion: "1", RunId: run, Verdict: verdict}}
}

const (
	suspected = controlv1.FindingVerdict_FINDING_VERDICT_SUSPECTED
	confirmed = controlv1.FindingVerdict_FINDING_VERDICT_CONFIRMED
)

func TestGroupingByRuleKeepsOneOccurrencePerFinding(t *testing.T) {
	records := []*findingv1alpha1.FindingRecord{
		finding("fnd-b", "repeated_denial", "run-1", suspected),
		finding("fnd-a", "repeated_denial", "run-1", suspected),
		finding("fnd-c", "skipped_step", "run-2", suspected),
		finding("fnd-a", "repeated_denial", "run-1", confirmed),
		finding("fnd-a", "repeated_denial", "run-1", confirmed),
	}
	g, err := review.GroupFindings(review.ByRule, "acme", "orders", records)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Groups) != 2 || g.Ungrouped != 0 {
		t.Fatalf("= %d groups, %d ungrouped; want 2 and 0", len(g.Groups), g.Ungrouped)
	}
	denial := g.Groups[0]
	if denial.ID != "grp-87397cd2a7381a600aca4a0b9af46199" {
		denial = g.Groups[1]
	}
	want := []review.Member{{FindingID: "fnd-a", Verdict: "FINDING_VERDICT_CONFIRMED"}, {FindingID: "fnd-b", Verdict: "FINDING_VERDICT_SUSPECTED"}}
	if denial.ID != "grp-87397cd2a7381a600aca4a0b9af46199" || len(denial.Members) != 2 || denial.Members[0] != want[0] || denial.Members[1] != want[1] {
		t.Fatalf("the repeated_denial group = %+v, want %s holding %v", denial, "grp-87397cd2a7381a600aca4a0b9af46199", want)
	}
	if denial.Digest != "sha256:1e68ee680802b143c822e020be16e6e4dc84bd2d32c44b8db02600a4f62a399d" {
		t.Errorf("the digest = %s", denial.Digest)
	}
	if g.Groups[0].ID > g.Groups[1].ID {
		t.Errorf("the groups are not in order of their ids: %s, %s", g.Groups[0].ID, g.Groups[1].ID)
	}
}

func TestAFindingWithoutItsKeyIsCountedUngrouped(t *testing.T) {
	records := []*findingv1alpha1.FindingRecord{
		finding("fnd-a", "r", "run-1", suspected, "req-1"),
		finding("fnd-b", "r", "", suspected),
	}
	run, err := review.GroupFindings(review.ByRun, "acme", "orders", records)
	if err != nil || len(run.Groups) != 1 || run.Ungrouped != 1 || run.Groups[0].ID != "grp-e1d8c4eed7d9e7d3945975acf37b3b87" {
		t.Errorf("by run = %+v, %v; want the run-1 group and one ungrouped", run, err)
	}
	records[0].Detector = &findingv1alpha1.DetectorRef{DetectorId: "acme-scan"}
	res, err := review.GroupFindings(review.ByResource, "acme", "orders", records)
	if err != nil || len(res.Groups) != 1 || res.Ungrouped != 1 || res.Groups[0].ID != "grp-10312384b67e4aa0992cfbd7c725bf2f" {
		t.Errorf("by resource = %+v, %v; want the req-1 group of acme-scan and one ungrouped", res, err)
	}
}

func TestGroupingRefusesAnotherProjectAndAnUnknownKey(t *testing.T) {
	other := finding("fnd-x", "r", "run-1", suspected)
	other.ProjectId = "billing"
	records := []*findingv1alpha1.FindingRecord{finding("fnd-a", "r", "run-1", suspected), other}
	if _, err := review.GroupFindings(review.ByRule, "acme", "orders", records); !errors.Is(err, review.ErrCrossProject) {
		t.Errorf("a finding of another project: %v, want ErrCrossProject", err)
	}
	if _, err := review.GroupFindings(review.ByRule, "acme", "orders", records[:1]); err != nil {
		t.Errorf("the control, one project's finding: %v", err)
	}
	if _, err := review.GroupFindings(review.By("severity"), "acme", "orders", records[:1]); !errors.Is(err, review.ErrMalformed) {
		t.Errorf("an unknown key: %v, want ErrMalformed", err)
	}
	unspecified := finding("fnd-a", "r", "run-1", controlv1.FindingVerdict_FINDING_VERDICT_UNSPECIFIED)
	if _, err := review.GroupFindings(review.ByRule, "acme", "orders", []*findingv1alpha1.FindingRecord{unspecified}); !errors.Is(err, review.ErrMalformed) {
		t.Errorf("an unspecified verdict: %v, want ErrMalformed", err)
	}
}
