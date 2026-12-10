package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/trust"
)

// signedReviewTree is a review tree beside a signed layout: the roster of
// newSignedImport, in which dave administers acme/orders, alice operates
// there and mallory is no operator, and an authority floor of its own.
type signedReviewTree struct {
	reviewTree
	trust signedImport
}

func newSignedReviewTree(t *testing.T) signedReviewTree {
	t.Helper()
	return signedReviewTree{reviewTree: newReviewTree(t), trust: newSignedImport(t)}
}

func (tr signedReviewTree) signedReview(t *testing.T, who, base string, extra ...string) (int, string, string) {
	t.Helper()
	return tr.review(t, base, "in_review", append([]string{"--key", tr.trust.keys[who], "--roster", tr.trust.roster,
		"--root-key", tr.trust.rootKey, "--roster-floor", tr.trust.floor}, extra...)...)
}

// TestASignedReviewNamesTheOperatorTheRosterVouchedFor: alice, who operates
// acme/orders, signs a review under the review act; it names her as its
// author, authenticated when written, and carries the signature.
func TestASignedReviewNamesTheOperatorTheRosterVouchedFor(t *testing.T) {
	tr := newSignedReviewTree(t)
	code, out, errOut := tr.signedReview(t, "alice", "0")
	wantStatus(t, "alice's review", code, exitOK, out, errOut, "alice, authenticated when written by roster/roster-a serial 1 under the review act")
	c, err := reviewlog.Read(tr.reviews)
	if err != nil || len(c.Lines) != 1 {
		t.Fatalf("read %d reviews, %v", len(c.Lines), err)
	}
	l := c.Lines[0]
	if l.Authority.Kind != review.AuthorityRoster || l.Review.Author != "alice" || l.Review.KeyID == "" || len(l.Authority.Signature) != 64 {
		t.Errorf("the line = %+v, want alice's, signed, vouched for by the roster", l)
	}
	code, out, errOut = tr.history(t)
	wantStatus(t, "findings history", code, exitOK, out, errOut, "alice, signed, not verified now")
	if strings.Contains(out, "authenticated") {
		t.Errorf("history with no roster shows a signature nothing verified as authenticated: %q", out)
	}
	code, out, errOut = tr.history(t, tr.judged()...)
	wantStatus(t, "findings history against the roster", code, exitOK, out, errOut, "alice, authenticated now: the signature verifies under roster/roster-a")
}

// TestASignedReviewIsRefusedWithoutTheReviewAct: mallory is no operator of
// the roster, and alice operates no other project, so neither review is
// written; a claim beside a key is a usage error.
func TestASignedReviewIsRefusedWithoutTheReviewAct(t *testing.T) {
	tr := newSignedReviewTree(t)
	code, out, errOut := tr.signedReview(t, "mallory", "0")
	wantStatus(t, "mallory's review", code, exitFail, out, errOut, "is no operator's key in roster roster-a")
	other := filepath.Join(tr.dir, "billing")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	billing := finding(7, reviewRun, denial, suspectedVerdict)
	billing.ProjectId = "billing"
	appendLog(t, other, billing)
	code, out, errOut = invoke(t, "findings", "review", "--reviews", filepath.Join(tr.dir, "billing-reviews"), "--findings", other,
		"--finding", fid(7), "--state", "open", "--base", "0", "--key", tr.trust.keys["alice"], "--roster", tr.trust.roster,
		"--root-key", tr.trust.rootKey, "--roster-floor", tr.trust.floor)
	wantStatus(t, "alice's review of billing", code, exitFail, out, errOut, "alice may not review tenant acme project billing: no_grant")
	code, out, errOut = tr.signedReview(t, "alice", "0", "--author", "dave")
	wantStatus(t, "a claim beside a key", code, exitUsage, out, errOut)
	if c, err := reviewlog.Read(tr.reviews); err == nil {
		t.Errorf("a refused review left %d reviews", len(c.Lines))
	}
}

// TestALogOfOneAuthorityRefusesTheOther: over alice's signed revision 1, a
// claim is refused and writes nothing; over a claimed revision 1, alice's
// signed review is refused, so no operator signs over a claim.
func TestALogOfOneAuthorityRefusesTheOther(t *testing.T) {
	tr := newSignedReviewTree(t)
	code, out, errOut := tr.signedReview(t, "alice", "0")
	wantStatus(t, "alice's review", code, exitOK, out, errOut)
	code, out, errOut = invoke(t, "findings", "review", "--reviews", tr.reviews, "--findings", tr.findings, "--finding", fid(1),
		"--state", "closed", "--disposition", "false_positive", "--base", "1", "--author", "dave")
	wantStatus(t, "a claim over alice's review", code, exitFail, out, errOut, "refused, nothing written", "signed under a roster")
	wantReviews(t, tr.reviews, 1)

	claims := newSignedReviewTree(t)
	code, out, errOut = claims.review(t, "0", "open")
	wantStatus(t, "a claimed review", code, exitOK, out, errOut)
	code, out, errOut = claims.signedReview(t, "alice", "1")
	wantStatus(t, "alice's review over a claim", code, exitFail, out, errOut, "refused, nothing written", "holds claimed reviews")
	wantReviews(t, claims.reviews, 1)
}

func wantReviews(t *testing.T, dir string, n int) {
	t.Helper()
	if c, err := reviewlog.Read(dir); err != nil || len(c.Lines) != n {
		t.Errorf("the reviews log holds %d reviews, %v; want %d", len(c.Lines), err, n)
	}
}

// writeForged appends to a new reviews log in dir a review of fid(1) whose
// line names subject, keyID, issuer and serial of a roster of zero digest as
// its authority, with a signature of zeros no key made.
func writeForged(t *testing.T, dir, subject, keyID, issuer string, serial int64) {
	t.Helper()
	r := review.Review{Tenant: "acme", Project: "orders", Author: subject, Revision: 1, State: review.StateClosed,
		Disposition: review.DispositionAcceptedRisk, ReviewedAt: time.Unix(1_800_000_000, 0).UTC(), Alg: "ed25519", KeyID: keyID,
		Target: review.Target{FindingID: fid(1), Verdict: "FINDING_VERDICT_SUSPECTED"}}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	line, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityRoster, Issuer: issuer, Subject: subject, KeyID: keyID,
		RosterSerial: serial, RosterDigest: "sha256:" + strings.Repeat("0", 64), Signature: make([]byte, 64)})
	if err != nil {
		t.Fatal(err)
	}
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(context.Background(), line); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestHistoryShowsAsAuthenticatedOnlyASignatureItVerified: a line naming
// alice's key with a signature no key made, a key the roster does not name,
// another roster, the roster's own serial with another digest, and a later
// serial are each not authenticated against the roster, at serial 2, which
// exits 1; without the roster each is shown signed and not verified.
func TestHistoryShowsAsAuthenticatedOnlyASignatureItVerified(t *testing.T) {
	tr := newSignedReviewTree(t)
	tr.trust.writeRoster(t, 2)
	tr.takeIntoFloor(t)
	alice := policykey.KeyID(publicHalf(signedKey("alice")))
	for name, c := range map[string]struct {
		subject, keyID, issuer string
		serial                 int64
		says                   string
	}{
		"a signature no key made": {"alice", alice, "roster/roster-a", 1, "the signature does not verify under key " + alice},
		"a key the roster does not name": {"dave", "ed25519:" + strings.Repeat("ab", 32), "roster/roster-a", 1,
			"roster roster-a names no key ed25519:" + strings.Repeat("ab", 32)},
		"another roster": {"alice", alice, "roster/roster-b", 1, "signed under roster/roster-b, and the roster given is roster/roster-a"},
		"another digest of the roster's serial": {"alice", alice, "roster/roster-a", 2,
			"the line names serial 2 of digest sha256:" + strings.Repeat("0", 64) + ", and the roster given of that serial is sha256:"},
		"a later serial": {"alice", alice, "roster/roster-a", 3, "written under serial 3, and the roster given is serial 2: it is not verifiable"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(tr.dir, strings.ReplaceAll(name, " ", "-"))
			writeForged(t, dir, c.subject, c.keyID, c.issuer, c.serial)
			args := []string{"findings", "history", "--reviews", dir, "--findings", tr.findings}
			code, out, errOut := invoke(t, append(args, tr.judged()...)...)
			wantStatus(t, "history against the roster", code, exitFail, out, errOut, c.subject+", not authenticated: "+c.says,
				"1 review(s) whose signature was not verified")
			if strings.Contains(out, "authenticated now") {
				t.Errorf("history shows a forged line as authenticated: %q", out)
			}
			code, out, errOut = invoke(t, args...)
			wantStatus(t, "history with no roster", code, exitOK, out, errOut, c.subject+", signed, not verified now")
			if strings.Contains(out, ", authenticated") {
				t.Errorf("history with no roster shows a forged line as authenticated: %q", out)
			}
		})
	}
	code, out, errOut := invoke(t, "findings", "history", "--reviews", tr.reviews, "--findings", tr.findings, "--roster", tr.trust.roster)
	wantStatus(t, "--roster without --root-key", code, exitUsage, out, errOut)
}

// TestASignedGroupReviewOfTheBoundIsWritten: alice signs a review of a
// group of MaxGroupMembers findings, which the format and the flags allow;
// one member more is refused before anything is signed.
func TestASignedGroupReviewOfTheBoundIsWritten(t *testing.T) {
	tr := newSignedReviewTree(t)
	var fs []*findingv1alpha1.FindingRecord
	for n := 10; n < 10+review.MaxGroupMembers-3; n++ {
		fs = append(fs, finding(n, reviewRun, denial, suspectedVerdict))
	}
	appendLog(t, tr.findings, fs...)
	code, out, errOut := tr.signedReview(t, "alice", "0", "--group-by", "run")
	wantStatus(t, "a signed review of a group at the bound", code, exitOK, out, errOut, fmt.Sprintf("members  %d, bound by", review.MaxGroupMembers))
	code, out, errOut = tr.history(t, tr.judged()...)
	wantStatus(t, "history of the group review", code, exitOK, out, errOut, "alice, authenticated now")
	appendLog(t, tr.findings, finding(9999, reviewRun, denial, suspectedVerdict))
	code, out, errOut = tr.signedReview(t, "alice", "1", "--group-by", "run")
	wantStatus(t, "a group past the bound", code, exitFail, out, errOut, fmt.Sprintf("has %d members, and a review binds at most %d", review.MaxGroupMembers+1, review.MaxGroupMembers))
	if strings.Contains(errOut, "too_large") {
		t.Errorf("the group past the bound reached the authenticator: %q", errOut)
	}
}

// writeReviewRoster writes at path the roster id at serial, signed by the
// root key of newSignedImport, naming alice's key as an operator with one
// grant at the operate level over tenant and project, and returns its
// digest.
func writeReviewRoster(t *testing.T, path, id string, serial int, tenant, project string) string {
	t.Helper()
	return writeRosterNaming(t, path, id, serial, "alice", "alice", tenant, project)
}

// writeRosterNaming is writeReviewRoster naming the key of keyName for the
// operator subject.
func writeRosterNaming(t *testing.T, path, id string, serial int, keyName, subject, tenant, project string) string {
	t.Helper()
	pub := publicHalf(signedKey(keyName))
	entries := []any{map[string]any{"keyId": policykey.KeyID(pub), "alg": "ed25519", "role": "operator", "subject": subject,
		"publicKey": policykey.FormatPublic(pub), "grants": []any{map[string]any{"tenant": tenant, "project": project, "level": "operate"}}}}
	source, err := canon.Canonicalize(map[string]any{"kind": trust.DocumentKind, "rosterId": id, "serial": serial, "keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	env, doc, err := trust.SignDocument(source, time.Now().UTC().Truncate(time.Second), time.Hour, seeded(0x7e))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := trust.MarshalFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return doc.Digest()
}

// appendLines appends lines, each under the authority edit makes of its
// own, to the reviews log of acme/orders in dir, making it when absent.
func appendLines(t *testing.T, dir string, edit func(*review.Authority), lines ...review.Line) {
	t.Helper()
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		a := line.Authority
		edit(&a)
		raw, err := review.MarshalLine(line.Body, a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(context.Background(), raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func readLines(t *testing.T, dir string) reviewlog.Committed {
	t.Helper()
	c, err := reviewlog.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// historyNotAuthenticated runs history over dir judged by the trust flags
// judged and wants a review of alice's not authenticated, with every text
// of says, and exit 1.
func historyNotAuthenticated(t *testing.T, tr signedReviewTree, what, dir string, judged []string, says ...string) {
	t.Helper()
	code, out, errOut := invoke(t, append([]string{"findings", "history", "--reviews", dir, "--findings", tr.findings}, judged...)...)
	wantStatus(t, what, code, exitFail, out, errOut, append([]string{"alice, not authenticated: "}, says...)...)
	if strings.Contains(out, "authenticated now") {
		t.Errorf("%s: a review is shown authenticated: %q", what, out)
	}
}

// TestASignedReviewIsBoundToItsLog: alice's review copied unchanged into
// another reviews log of acme/orders is not authenticated there, though it
// is in its own.
func TestASignedReviewIsBoundToItsLog(t *testing.T) {
	tr := newSignedReviewTree(t)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	copied := filepath.Join(tr.dir, "copied")
	appendLines(t, copied, func(*review.Authority) {}, readLines(t, tr.reviews).Lines...)
	if readLines(t, copied).LogID == readLines(t, tr.reviews).LogID {
		t.Fatal("the copy has the log id of the original; the case shows nothing")
	}
	code, out, errOut := tr.history(t, tr.judged()...)
	wantStatus(t, "history of the original", code, exitOK, out, errOut, "alice, authenticated now")
	historyNotAuthenticated(t, tr, "history of the copy", copied, tr.judged(), "the signature does not verify under key")
}

// forkOfReviews makes tr's reviews log, empty, and a copy of it of the same
// log id, whose path it returns, so a line of the one can be relabelled into
// the other with only its authority changed.
func forkOfReviews(t *testing.T, tr signedReviewTree) string {
	t.Helper()
	appendLines(t, tr.reviews, func(*review.Authority) {})
	fork := filepath.Join(tr.dir, "fork")
	copyLog(t, tr.reviews, fork)
	if readLines(t, fork).LogID != readLines(t, tr.reviews).LogID {
		t.Fatal("the copy has another log id; a relabelled line would be refused for its log alone")
	}
	return fork
}

// TestASignedReviewIsBoundToItsRoster: alice's review relabelled to
// roster-b, of the same root key, in a log of the same id, is not
// authenticated under roster-b, whether roster-b grants her the review of
// acme/orders or not.
func TestASignedReviewIsBoundToItsRoster(t *testing.T) {
	for name, project := range map[string]string{"roster-b grants alice acme/orders": "orders", "roster-b grants alice another project": "elsewhere"} {
		t.Run(name, func(t *testing.T) {
			tr := newSignedReviewTree(t)
			moved := forkOfReviews(t, tr)
			if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
				t.Fatal(out, errOut)
			}
			rosterB := filepath.Join(tr.dir, "roster-b.json")
			digest := writeReviewRoster(t, rosterB, "roster-b", 1, "acme", project)
			appendLines(t, moved, func(a *review.Authority) { a.Issuer, a.RosterDigest = "roster/roster-b", digest }, readLines(t, tr.reviews).Lines...)
			floorB := newRosterFloor(t, tr, "floor-b", "roster-b")
			if _, err := policystate.RaiseAuthority(t.Context(), floorB, "roster-b", 1, digest); err != nil {
				t.Fatal(err)
			}
			historyNotAuthenticated(t, tr, "history under roster-b", moved, tr.judgedBy(rosterB, floorB))
		})
	}
}

// TestASignedReviewIsBoundToItsSerial: alice's review written under serial
// 2, relabelled to serial 1 in a log of the same id, is not authenticated
// under serial 2, which holds no digest of serial 1 to hold the line to.
func TestASignedReviewIsBoundToItsSerial(t *testing.T) {
	tr := newSignedReviewTree(t)
	tr.trust.writeRoster(t, 2)
	relabelled := forkOfReviews(t, tr)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	appendLines(t, relabelled, func(a *review.Authority) { a.RosterSerial, a.RosterDigest = 1, "sha256:"+strings.Repeat("11", 32) },
		readLines(t, tr.reviews).Lines...)
	historyNotAuthenticated(t, tr, "history of the relabelled line", relabelled, tr.judged(), "the signature does not verify under key")
}

// copyLog copies the log in src to dst, each file with its own mode, so dst
// is a log of src's id.
func copyLog(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own log
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), raw, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestASignedReviewIsBoundToItsBase: two logs of one id, each with its own
// revision 1 of a finding by alice; her revision 2 written over the first
// log's, copied onto the second's, is not authenticated there.
func TestASignedReviewIsBoundToItsBase(t *testing.T) {
	tr := newSignedReviewTree(t)
	fork := forkOfReviews(t, tr)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	if code, out, errOut := tr.signedReview(t, "alice", "1"); code != exitOK {
		t.Fatal(out, errOut)
	}
	code, out, errOut := invoke(t, "findings", "review", "--reviews", fork, "--findings", tr.findings, "--finding", fid(1),
		"--state", "open", "--base", "0", "--key", tr.trust.keys["alice"], "--roster", tr.trust.roster,
		"--root-key", tr.trust.rootKey, "--roster-floor", tr.trust.floor)
	wantStatus(t, "alice's revision 1 in the fork", code, exitOK, out, errOut)
	original := readLines(t, tr.reviews)
	appendLines(t, fork, func(*review.Authority) {}, original.Lines[1])
	code, out, errOut = tr.history(t, tr.judged()...)
	wantStatus(t, "history of the original", code, exitOK, out, errOut, "alice, authenticated now")
	code, out, errOut = invoke(t, append([]string{"findings", "history", "--reviews", fork, "--findings", tr.findings}, tr.judged()...)...)
	wantStatus(t, "history of the fork", code, exitFail, out, errOut, "1 review(s) whose signature was not verified")
	if !strings.Contains(out, "revision 1: open\n  author   alice, authenticated now") || !strings.Contains(out, "revision 2 (latest): in_review\n  author   alice, not authenticated") {
		t.Errorf("history of the fork: want revision 1 authenticated and revision 2 not: %q", out)
	}
}

// TestHistoryRefusesALineOfALaterSerial: a review written under serial 2,
// or relabelled to serial 99 of a digest no roster has, is not verifiable
// against serial 1 under a floor at serial 1.
func TestHistoryRefusesALineOfALaterSerial(t *testing.T) {
	tr := newSignedReviewTree(t)
	tr.trust.writeRoster(t, 2)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	tr.trust.writeRoster(t, 1)
	tr.trust.floor = newRosterFloor(t, tr, "floor-at-1", "roster-a")
	tr.takeIntoFloor(t)
	judged := tr.judged()
	historyNotAuthenticated(t, tr, "history against serial 1", tr.reviews, judged,
		"written under serial 2, and the roster given is serial 1: it is not verifiable against an earlier roster")
	relabelled := filepath.Join(tr.dir, "relabelled")
	appendLines(t, relabelled, func(a *review.Authority) { a.RosterSerial, a.RosterDigest = 99, "sha256:"+strings.Repeat("11", 32) },
		readLines(t, tr.reviews).Lines...)
	historyNotAuthenticated(t, tr, "history of serial 99", relabelled, judged, "written under serial 99, and the roster given is serial 1")
}

// TestHistoryJudgesTheGrantNow: a review alice wrote under serial 1 is
// authenticated under serial 2 while it still grants her acme/orders, and
// not once serial 2 grants her another project only.
func TestHistoryJudgesTheGrantNow(t *testing.T) {
	tr := newSignedReviewTree(t)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	tr.trust.writeRoster(t, 2)
	code, out, errOut := tr.history(t, tr.judged()...)
	wantStatus(t, "history under serial 2", code, exitOK, out, errOut,
		"alice, authenticated now: the signature verifies under roster/roster-a", "; signed saying serial 1, judged now under serial 2")
	if strings.Contains(out, "judged when it was written") {
		t.Errorf("history says the grant was judged when written: %q", out)
	}
	writeReviewRoster(t, tr.trust.roster, "roster-a", 3, "acme", "elsewhere")
	historyNotAuthenticated(t, tr, "history under serial 3", tr.reviews, tr.judged(),
		"alice may not review tenant acme project orders under serial 3: no_grant")
}
