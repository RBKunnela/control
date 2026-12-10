package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/trust"
)

const reviewRun = "run-0123456789abcdef0123456789abcdef"

var suspectedVerdict = controlv1.FindingVerdict_FINDING_VERDICT_SUSPECTED

// reviewTree is an owner-only directory holding a findings log of
// acme/orders and the path of a reviews log, not made yet.
type reviewTree struct {
	dir, findings, reviews string
}

func newReviewTree(t *testing.T) reviewTree {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: an owner-only directory, which the owner must enter
		t.Fatal(err)
	}
	tr := reviewTree{dir: dir, findings: filepath.Join(dir, "findings"), reviews: filepath.Join(dir, "reviews")}
	appendLog(t, tr.findings, finding(1, reviewRun, denial, suspectedVerdict), finding(2, reviewRun, denial, suspectedVerdict),
		finding(3, reviewRun, outside, suspectedVerdict))
	return tr
}

func (tr reviewTree) review(t *testing.T, base, state string, extra ...string) (int, string, string) {
	t.Helper()
	args := []string{"findings", "review", "--reviews", tr.reviews, "--findings", tr.findings, "--state", state, "--base", base}
	if !strings.Contains(strings.Join(extra, " "), "--key") {
		args = append(args, "--author", "alice")
	}
	if !strings.Contains(strings.Join(extra, " "), "--finding ") {
		args = append(args, "--finding", fid(1))
	}
	return invoke(t, append(args, extra...)...)
}

func (tr reviewTree) history(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	return invoke(t, append([]string{"findings", "history", "--reviews", tr.reviews, "--findings", tr.findings}, extra...)...)
}

func wantStatus(t *testing.T, what string, code, want int, stdout, stderr string, says ...string) {
	t.Helper()
	if code != want {
		t.Fatalf("%s: exit %d, want %d; stdout %q, stderr %q", what, code, want, stdout, stderr)
	}
	for _, s := range says {
		if !strings.Contains(stdout+stderr, s) {
			t.Errorf("%s did not say %q: stdout %q, stderr %q", what, s, stdout, stderr)
		}
	}
}

// TestAReviewIsWrittenAndItsClaimLabelled: a review over base 0 is written
// as revision 1, its author labelled an unauthenticated claim where it is
// written and where it is read, with the verdict it saw.
func TestAReviewIsWrittenAndItsClaimLabelled(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "in_review", "--note", "checking with the refunds team")
	wantStatus(t, "the first review", code, exitOK, out, errOut, "review of finding "+fid(1)+": revision 1 written",
		"alice, an unauthenticated claim", "FINDING_VERDICT_SUSPECTED seen")
	code, out, errOut = tr.history(t)
	wantStatus(t, "findings history", code, exitOK, out, errOut, "review of finding "+fid(1)+" revision 1 (latest): in_review",
		"alice, an unauthenticated claim", `note     "checking with the refunds team"`, "FINDING_VERDICT_SUSPECTED seen, unchanged")
}

// TestALaterVerdictShowsTheVerdictChanged: once the finding's verdict
// becomes another, the review that saw the first says so.
func TestALaterVerdictShowsTheVerdictChanged(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "closed", "--disposition", "false_positive")
	wantStatus(t, "the review", code, exitOK, out, errOut, "closed false_positive")
	appendLog(t, tr.findings, finding(1, reviewRun, denial, confirmed))
	code, out, errOut = tr.history(t)
	wantStatus(t, "findings history", code, exitOK, out, errOut,
		"FINDING_VERDICT_SUSPECTED seen, FINDING_VERDICT_CONFIRMED now: verdict changed since review")
}

// TestARevisionIsWrittenOnlyOverTheBaseTheLogHolds: a second review over
// base 0 is refused, and so is one over a revision never written; nothing
// is written by either, and one over revision 1 is written as 2.
func TestARevisionIsWrittenOnlyOverTheBaseTheLogHolds(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "open")
	wantStatus(t, "the first review", code, exitOK, out, errOut)
	code, out, errOut = tr.review(t, "0", "in_review")
	wantStatus(t, "a second review over base 0", code, exitFail, out, errOut, "refused, nothing written", "--base 0, and the log holds revision 1")
	code, out, errOut = tr.review(t, "4", "in_review")
	wantStatus(t, "a review over revision 4", code, exitFail, out, errOut, "refused, nothing written", "does not hold the revision")
	code, out, errOut = tr.review(t, "1", "in_review")
	wantStatus(t, "a review over revision 1", code, exitOK, out, errOut, "revision 2 written")
	c, err := reviewlog.Read(tr.reviews)
	if err != nil || len(c.Lines) != 2 {
		t.Fatalf("the log holds %d reviews, %v; want 2", len(c.Lines), err)
	}
}

// TestATargetMustBeAFindingOfTheProjectsLogs: a finding the logs given do
// not hold is refused before any reviews log is made; logs holding findings
// of two projects are refused; and a reviews log of one project takes no
// review of another's finding.
func TestATargetMustBeAFindingOfTheProjectsLogs(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "open", "--finding", fid(9))
	wantStatus(t, "a finding the logs do not hold", code, exitFail, out, errOut, "hold no finding")
	if _, err := os.Lstat(tr.reviews); !os.IsNotExist(err) {
		t.Errorf("the refused review made the reviews log: %v", err)
	}
	other := filepath.Join(tr.dir, "billing")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	billing := finding(7, reviewRun, denial, suspectedVerdict)
	billing.ProjectId = "billing"
	appendLog(t, other, billing)
	code, out, errOut = tr.review(t, "0", "open", "--finding", fid(7), "--findings", other)
	wantStatus(t, "logs of two projects", code, exitFail, out, errOut, "a review reads one project's findings")
	code, out, errOut = tr.review(t, "0", "open")
	wantStatus(t, "the control, a review of acme/orders", code, exitOK, out, errOut)
	code, out, errOut = invoke(t, "findings", "review", "--reviews", tr.reviews, "--findings", other, "--finding", fid(7),
		"--state", "open", "--base", "0", "--author", "alice")
	wantStatus(t, "billing's finding into acme/orders's reviews log", code, exitFail, out, errOut, "another tenant or project")
	code, out, errOut = invoke(t, "findings", "history", "--reviews", tr.reviews, "--findings", other)
	wantStatus(t, "the history read against billing's findings", code, exitUsage, out, errOut, "another tenant or project")
}

// TestAGroupReviewCoversOnlyTheMembersItBound: a review of the finding's
// group under rule binds the group's two members; a third finding of the
// rule written later is not covered, and the history says the members
// changed.
func TestAGroupReviewCoversOnlyTheMembersItBound(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "closed", "--disposition", "accepted_risk", "--group-by", "rule")
	wantStatus(t, "the group review", code, exitOK, out, errOut, "review of group grp-", "(rule supervise "+denial+" 2)", "members  2, bound by sha256:")
	c, err := reviewlog.Read(tr.reviews)
	if err != nil || len(c.Lines) != 1 {
		t.Fatalf("read %d reviews, %v", len(c.Lines), err)
	}
	g := c.Lines[0].Review.Target.Group
	if len(g.Members) != 2 || g.Members[0].FindingID != fid(1) || g.Members[1].FindingID != fid(2) {
		t.Fatalf("the review bound %+v, want %s and %s", g.Members, fid(1), fid(2))
	}
	code, out, errOut = tr.history(t)
	wantStatus(t, "the history before a third finding", code, exitOK, out, errOut, "members  2 bound, unchanged")
	appendLog(t, tr.findings, finding(4, reviewRun, denial, suspectedVerdict))
	code, out, errOut = tr.history(t)
	wantStatus(t, "the history after a third finding", code, exitOK, out, errOut,
		"members  2 bound, 3 now: members changed since review, and the review covers only those it bound")
}

func TestAReviewIsRefusedItsUsageErrors(t *testing.T) {
	tr := newReviewTree(t)
	for name, extra := range map[string][]string{
		"closed without a disposition":   {"--state", "closed"},
		"a disposition of an open state": {"--disposition", "false_positive"},
		"a key that is none":             {"--group-by", "severity"},
		"a state that is none":           {"--state", "dismissed"},
	} {
		code, out, errOut := tr.review(t, "0", "open", extra...)
		wantStatus(t, name, code, exitUsage, out, errOut)
	}
	code, out, errOut := invoke(t, "findings", "review", "--reviews", tr.reviews, "--findings", tr.findings, "--finding", fid(1),
		"--state", "open", "--author", "alice")
	wantStatus(t, "no --base", code, exitUsage, out, errOut)
	code, out, errOut = tr.review(t, "0", "open", "--note", strings.Repeat("n", 513))
	wantStatus(t, "a note past its bound", code, exitFail, out, errOut, "not one the format carries")
	if _, err := os.Lstat(tr.reviews); !os.IsNotExist(err) {
		t.Errorf("a refused review made the reviews log: %v", err)
	}
}

// TestAHistoryNamesAReviewItCannotJudge: a review of a finding the findings
// logs given no longer hold is shown, its verdict now unknown, and the
// history exits 1.
func TestAHistoryNamesAReviewItCannotJudge(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "open")
	wantStatus(t, "the review", code, exitOK, out, errOut)
	empty := filepath.Join(tr.dir, "other-findings")
	appendLog(t, empty, finding(5, reviewRun, denial, suspectedVerdict))
	code, out, errOut = invoke(t, "findings", "history", "--reviews", tr.reviews, "--findings", empty)
	wantStatus(t, "the history", code, exitFail, out, errOut, "the finding is not in the findings logs given, so its verdict now is unknown",
		"1 review(s) name a target the findings logs given do not hold")
}

// TestARefusalSaysWhatTheLogHolds: a refused review names the target's
// revision the log holds, and says it holds no review of a target it has
// none of.
func TestARefusalSaysWhatTheLogHolds(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "open")
	wantStatus(t, "the first review", code, exitOK, out, errOut)
	code, out, errOut = tr.review(t, "3", "open")
	wantStatus(t, "a review over revision 3", code, exitFail, out, errOut, "--base 3, and the log holds revision 1 of "+fid(1))
	code, out, errOut = tr.review(t, "2", "open", "--finding", fid(2))
	wantStatus(t, "a review over revision 2 of another finding", code, exitFail, out, errOut, "--base 2, and the log holds no review of "+fid(2))
}

// TestASignedReviewIsRefusedWhenTheRosterMoves: a roster of serial 2 that
// replaces serial 1 between the review's signing and the port's judgement
// refuses the review, and no reviews log is made.
func TestASignedReviewIsRefusedWhenTheRosterMoves(t *testing.T) {
	tr := newSignedReviewTree(t)
	was := openRoster
	t.Cleanup(func() { openRoster = was })
	openRoster = func(ctx context.Context, c trust.Config) (trust.Roster, error) {
		tr.trust.writeRoster(t, 2)
		return was(ctx, c)
	}
	code, out, errOut := tr.signedReview(t, "alice", "0")
	wantStatus(t, "a review over a roster that moved", code, exitFail, out, errOut, "refused, nothing written",
		"signed under roster roster-a serial 1, and the roster port judged it under roster/roster-a serial 2")
	if _, err := os.Lstat(tr.reviews); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused first review made the reviews log: %v", err)
	}
}

// TestAFirstReviewIsRefusedWhenAnotherWriterMadeTheLog: a first review
// signed for a log not there yet is refused once another writer made the log
// at the name while it was signed, and that log takes nothing.
func TestAFirstReviewIsRefusedWhenAnotherWriterMadeTheLog(t *testing.T) {
	tr := newReviewTree(t)
	r := review.Review{Tenant: "acme", Project: "orders", Author: "alice", Revision: 1, State: review.StateOpen,
		ReviewedAt: time.Unix(1_800_000_000, 0).UTC(), Target: review.Target{FindingID: fid(1), Verdict: "FINDING_VERDICT_SUSPECTED"}}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	line, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
	if err != nil {
		t.Fatal(err)
	}
	signs := 0
	_, err = appendReview(tr.reviews, r, func(review.Binding) ([]byte, error) {
		signs++
		appendLines(t, tr.reviews, func(*review.Authority) {})
		return line, nil
	})
	if !errors.Is(err, errLogMade) || signs != 1 {
		t.Fatalf("a first review into a log another writer made: %v after %d signing(s), want errLogMade after one", err, signs)
	}
	wantReviews(t, tr.reviews, 0)
}

// TestASignedReviewIsRefusedWhenThePortDisagrees: a roster that replaces the
// one read before the port opens, naming no key of alice's or naming her key
// for carol, refuses the review: the port did not authenticate the signature,
// or permits another operator than the review names.
func TestASignedReviewIsRefusedWhenThePortDisagrees(t *testing.T) {
	for name, c := range map[string]struct {
		keyName, subject, says string
	}{
		"no key of alice's":     {"dave", "dave", "the review's signature was not authenticated: unknown_key"},
		"alice's key for carol": {"alice", "carol", "the permission is of another operator than the review names"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newSignedReviewTree(t)
			was := openRoster
			t.Cleanup(func() { openRoster = was })
			openRoster = func(ctx context.Context, cfg trust.Config) (trust.Roster, error) {
				writeRosterNaming(t, tr.trust.roster, "roster-a", 2, c.keyName, c.subject, "acme", "orders")
				return was(ctx, cfg)
			}
			code, out, errOut := tr.signedReview(t, "alice", "0")
			wantStatus(t, name, code, exitFail, out, errOut, "refused, nothing written", c.says)
			if _, err := os.Lstat(tr.reviews); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a refused first review made the reviews log: %v", err)
			}
		})
	}
}

// TestHistoryRefusesALineNamingAnotherAuthorThanItsKey: a review naming dave
// as its author, signed by alice's key over its own statement, is not
// authenticated: the roster names that key for alice.
func TestHistoryRefusesALineNamingAnotherAuthorThanItsKey(t *testing.T) {
	tr := newSignedReviewTree(t)
	digest := writeReviewRoster(t, tr.trust.roster, "roster-a", 1, "acme", "orders")
	appendLines(t, tr.reviews, func(*review.Authority) {})
	alice := policykey.KeyID(publicHalf(signedKey("alice")))
	r := review.Review{Tenant: "acme", Project: "orders", Author: "dave", Revision: 1, State: review.StateOpen, Alg: "ed25519", KeyID: alice,
		ReviewedAt: time.Unix(1_800_000_000, 0).UTC(), Target: review.Target{FindingID: fid(1), Verdict: "FINDING_VERDICT_SUSPECTED"}}
	statement, err := r.Statement(review.Binding{LogID: readLines(t, tr.reviews).LogID, RosterID: "roster-a", RosterSerial: 1})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignBytesAs(operators.ReviewPayloadType, statement, signedKey("alice"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	line := review.Line{Body: body, Authority: review.Authority{Kind: review.AuthorityRoster, Issuer: "roster/roster-a", Subject: "dave",
		KeyID: alice, RosterSerial: 1, RosterDigest: digest, Signature: sig}}
	appendLines(t, tr.reviews, func(*review.Authority) {}, line)
	tr.takeIntoFloor(t)
	code, out, errOut := tr.history(t, tr.judged()...)
	wantStatus(t, "history of dave's review under alice's key", code, exitFail, out, errOut,
		"dave, not authenticated: roster roster-a names key "+alice+" for another than operator dave")
	if strings.Contains(out, "authenticated now") {
		t.Errorf("a review naming another author than its key's is shown authenticated: %q", out)
	}
}

// TestTheVerdictSeenIsTheFindingsLast: a review written after a finding's
// verdict changed records the verdict of its last record, which history
// then shows unchanged.
func TestTheVerdictSeenIsTheFindingsLast(t *testing.T) {
	tr := newReviewTree(t)
	appendLog(t, tr.findings, finding(1, reviewRun, denial, confirmed))
	code, out, errOut := tr.review(t, "0", "open")
	wantStatus(t, "the review", code, exitOK, out, errOut, "FINDING_VERDICT_CONFIRMED seen")
	code, out, errOut = tr.history(t)
	wantStatus(t, "findings history", code, exitOK, out, errOut, "FINDING_VERDICT_CONFIRMED seen, unchanged")
}

// TestAGroupReviewCountsTheVerdictsChangedSince: once one member of a
// reviewed group takes another verdict, history counts it, the members
// themselves unchanged.
func TestAGroupReviewCountsTheVerdictsChangedSince(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "open", "--group-by", "run")
	wantStatus(t, "the group review", code, exitOK, out, errOut, "members  3, bound by")
	code, out, errOut = tr.history(t)
	wantStatus(t, "history before", code, exitOK, out, errOut, "members  3 bound, unchanged\n")
	appendLog(t, tr.findings, finding(2, reviewRun, denial, confirmed))
	code, out, errOut = tr.history(t)
	wantStatus(t, "history after", code, exitOK, out, errOut, "members  3 bound, unchanged; 1 verdict(s) changed since review")
}

// TestOnlyTheLastRevisionIsLatest: of two revisions of one finding, only the
// second is marked latest.
func TestOnlyTheLastRevisionIsLatest(t *testing.T) {
	tr := newReviewTree(t)
	for _, base := range []string{"0", "1"} {
		if code, out, errOut := tr.review(t, base, "open"); code != exitOK {
			t.Fatal(out, errOut)
		}
	}
	code, out, errOut := tr.history(t)
	wantStatus(t, "findings history", code, exitOK, out, errOut, "revision 1: open\n", "revision 2 (latest): open\n")
	if strings.Contains(out, "revision 1 (latest)") {
		t.Errorf("revision 1 is marked latest beside revision 2: %q", out)
	}
}

// TestAReviewIsRefusedWhatItCannotRecord: a finding with no key under the
// grouping asked for is refused and nothing is written; a finding whose last
// verdict is none a review records, which no findings log this build writes
// holds, is refused by the target's reading.
func TestAReviewIsRefusedWhatItCannotRecord(t *testing.T) {
	tr := newReviewTree(t)
	code, out, errOut := tr.review(t, "0", "open", "--group-by", "resource")
	wantStatus(t, "a finding with no resource", code, exitFail, out, errOut, "has no resource to be grouped by")
	if _, err := os.Lstat(tr.reviews); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused review made the reviews log: %v", err)
	}
	var r review.Review
	err := targetOf(&r, findingsReviewArgs{finding: fid(9)}, []*findingv1alpha1.FindingRecord{finding(9, reviewRun, denial, controlv1.FindingVerdict(99))})
	if err == nil || !strings.Contains(err.Error(), "has no verdict a review records") {
		t.Errorf("a finding of no recordable verdict: %v", err)
	}
}

// TestHistoryCannotJudgeATargetTheFindingsNoLongerShow: a group the findings
// given hold no member of is not judged, which exits 1; a finding whose
// verdict now is none a review records, and a group that findings holding
// such a verdict cannot form, which no findings log this build writes holds,
// are not judged either.
func TestHistoryCannotJudgeATargetTheFindingsNoLongerShow(t *testing.T) {
	tr := newReviewTree(t)
	if code, out, errOut := tr.review(t, "0", "open", "--group-by", "run"); code != exitOK {
		t.Fatal(out, errOut)
	}
	other := filepath.Join(tr.dir, "other-findings")
	appendLog(t, other, finding(7, "run-"+strings.Repeat("ab", 16), denial, suspectedVerdict))
	code, out, errOut := invoke(t, "findings", "history", "--reviews", tr.reviews, "--findings", other)
	wantStatus(t, "a group the findings hold none of", code, exitFail, out, errOut, "the findings logs given hold none of the group now")

	c, err := reviewlog.Read(tr.reviews)
	if err != nil || len(c.Lines) != 1 {
		t.Fatalf("read %d reviews, %v", len(c.Lines), err)
	}
	none := finding(1, reviewRun, denial, controlv1.FindingVerdict(99))
	group := c.Lines[0].Review
	single := review.Review{Tenant: "acme", Project: "orders", Target: review.Target{FindingID: fid(1), Verdict: "FINDING_VERDICT_SUSPECTED"}}
	for name, tc := range map[string]struct {
		r    review.Review
		says string
	}{
		"a finding whose verdict now is none": {single, "the finding's verdict now is none a review records"},
		"a group findings cannot form":        {group, "bound; the group now is unknown"},
	} {
		j := judge{findings: []*findingv1alpha1.FindingRecord{finding(2, reviewRun, denial, suspectedVerdict), none},
			groups: map[review.By]map[string]review.Group{}}
		if now, ok := j.now(tc.r); ok || !strings.Contains(now, tc.says) {
			t.Errorf("%s: %q, %t; want %q, not judged", name, now, ok, tc.says)
		}
	}
}
