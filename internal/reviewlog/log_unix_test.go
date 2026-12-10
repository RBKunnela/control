//go:build unix

package reviewlog_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/recordlog"
	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/segmentlog"
)

var at = time.Date(2026, 11, 2, 9, 30, 0, 0, time.UTC)

// line is the claim's line of revision rev of a review of the finding id in
// acme/orders, or in project when given.
func line(t *testing.T, id string, rev int64, project ...string) []byte {
	t.Helper()
	r := review.Review{Tenant: "acme", Project: "orders", Author: "alice", Revision: rev, ReviewedAt: at, State: review.StateInReview,
		Target: review.Target{FindingID: id, Verdict: "FINDING_VERDICT_SUSPECTED"}}
	if len(project) > 0 {
		r.Project = project[0]
	}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	l, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func open(t *testing.T, dir string) *reviewlog.Log {
	t.Helper()
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders", SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func appendWants(t *testing.T, l *reviewlog.Log, raw []byte, want error) {
	t.Helper()
	_, err := l.Append(context.Background(), raw)
	if want == nil && err != nil || want != nil && !errors.Is(err, want) {
		t.Fatalf("append: %v, want %v", err, want)
	}
}

func newDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "reviews")
}

// TestARevisionIsTakenOnlyOverItsBase: revision n is written over n-1 alone;
// one already taken is a conflict and one over a revision never written an
// unknown base, before and after the log is opened again.
func TestARevisionIsTakenOnlyOverItsBase(t *testing.T) {
	dir := newDir(t)
	l := open(t, dir)
	appendWants(t, l, line(t, "fnd-a", 1), nil)
	appendWants(t, l, line(t, "fnd-a", 1), reviewlog.ErrConflict)
	appendWants(t, l, line(t, "fnd-a", 3), reviewlog.ErrUnknownBase)
	appendWants(t, l, line(t, "fnd-b", 2), reviewlog.ErrUnknownBase)
	appendWants(t, l, line(t, "fnd-a", 2), nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = open(t, dir)
	if rev, ok := l.Head("fnd-a"); !ok || rev != 2 {
		t.Fatalf("the reopened log's head of fnd-a = %d, %t; want 2", rev, ok)
	}
	appendWants(t, l, line(t, "fnd-a", 2), reviewlog.ErrConflict)
	appendWants(t, l, line(t, "fnd-a", 3), nil)
	appendWants(t, l, line(t, "fnd-b", 1), nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	wantRevisions(t, dir, 1, 2, 3, 1)
}

// TestBaseIsTheDigestOfTheTargetsLineBefore: a revision's base is the
// digest of its target's latest line, not another target's or an earlier
// one, before and after the log is opened again, and that of every line a
// read gives; none for a first review, and a revision Append refuses is
// refused.
func TestBaseIsTheDigestOfTheTargetsLineBefore(t *testing.T) {
	dir := newDir(t)
	l := open(t, dir)
	wantBase := func(target string, rev int64, want string, wantErr error) {
		t.Helper()
		got, err := l.Base(target, rev)
		if got != want || wantErr == nil && err != nil || wantErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("Base(%s, %d) = %q, %v; want %q, %v", target, rev, got, err, want, wantErr)
		}
	}
	digest := func(raw []byte) string { return review.LineDigest(raw[:len(raw)-1]) }
	wantBase("fnd-a", 1, "", nil)
	a1, b1, a2 := line(t, "fnd-a", 1), line(t, "fnd-b", 1), line(t, "fnd-a", 2)
	appendWants(t, l, a1, nil)
	appendWants(t, l, b1, nil)
	wantBase("fnd-a", 2, digest(a1), nil)
	appendWants(t, l, a2, nil)
	wantBase("fnd-a", 3, digest(a2), nil)
	wantBase("fnd-b", 2, digest(b1), nil)
	wantBase("fnd-a", 2, "", reviewlog.ErrConflict)
	wantBase("fnd-a", 4, "", reviewlog.ErrUnknownBase)
	wantBase("fnd-c", 2, "", reviewlog.ErrUnknownBase)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = open(t, dir)
	wantBase("fnd-a", 3, digest(a2), nil)
	c, err := reviewlog.Read(dir)
	if err != nil || len(c.Lines) != 3 {
		t.Fatalf("read %d lines, %v", len(c.Lines), err)
	}
	for i, raw := range [][]byte{a1, b1, a2} {
		if c.Lines[i].Digest != digest(raw) {
			t.Errorf("line %d read with digest %q, want %q", i, c.Lines[i].Digest, digest(raw))
		}
	}
}

// TestALogIsMadeUnderTheIDGiven: a log made with a log id is named by it,
// and one that exists keeps its own id whatever id it is opened with.
func TestALogIsMadeUnderTheIDGiven(t *testing.T) {
	dir := newDir(t)
	id := "log-" + strings.Repeat("0a", 16)
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders", LogID: id})
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Manifest().LogID; got != id {
		t.Errorf("the log made with id %s is named %q", id, got)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders", LogID: "log-" + strings.Repeat("0b", 16)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if got := l.Manifest().LogID; got != id {
		t.Errorf("the log opened again with another id is named %q, want its own %s", got, id)
	}
	other, err := reviewlog.NewLogID()
	if err != nil || len(other) != len(id) || !strings.HasPrefix(other, "log-") || other == id {
		t.Errorf("NewLogID = %q, %v; want log- and 32 hex digits", other, err)
	}
}

// TestALogIDIsLogAnd32LowercaseHexDigits: a log id given that is not "log-"
// and 32 lowercase hex digits is refused as a configuration, and no log is
// made; one that is opens.
func TestALogIDIsLogAnd32LowercaseHexDigits(t *testing.T) {
	for name, id := range map[string]string{
		"no prefix":              strings.Repeat("0a", 16),
		"another prefix":         "grp-" + strings.Repeat("0a", 16),
		"31 digits":              "log-" + strings.Repeat("0a", 15) + "0",
		"33 digits":              "log-" + strings.Repeat("0a", 16) + "0",
		"an uppercase digit":     "log-" + strings.Repeat("0a", 15) + "0A",
		"a digit outside hex":    "log-" + strings.Repeat("0a", 15) + "0g",
		"a newline":              "log-" + strings.Repeat("0a", 15) + "0\n",
		"the prefix in capitals": "LOG-" + strings.Repeat("0a", 16),
	} {
		dir := newDir(t)
		if l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders", LogID: id}); !errors.Is(err, recordlog.ErrConfig) {
			if err == nil {
				_ = l.Close()
			}
			t.Errorf("%s: Open with log id %q = %v, want recordlog.ErrConfig", name, id, err)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a refused log id left %s: %v", name, dir, err)
		}
	}
	l, err := reviewlog.Open(reviewlog.Config{Dir: newDir(t), Tenant: "acme", Project: "orders", LogID: "log-" + strings.Repeat("9f", 16)})
	if err != nil {
		t.Fatalf("Open with a log id of the form: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// wantRevisions reads the log in dir, of acme/orders, and requires its reviews to make the revisions want, in order.
func wantRevisions(t *testing.T, dir string, want ...int64) {
	t.Helper()
	c, err := reviewlog.Read(dir)
	if err != nil || c.Tenant != "acme" || c.Project != "orders" || c.LogID == "" {
		t.Fatalf("read %s/%s log %q, %v; want acme/orders named by a log id", c.Tenant, c.Project, c.LogID, err)
	}
	var revs []int64
	for _, x := range c.Lines {
		revs = append(revs, x.Review.Revision)
	}
	if !slices.Equal(revs, want) {
		t.Errorf("revisions read %v, want %v", revs, want)
	}
}

// TestAPrunedLogIsRefused: no command prunes a reviews log, so one whose
// manifest names a pruned segment, from an older build or a hand edit, is
// refused by the writer and by a read, whatever its segments left hold.
func TestAPrunedLogIsRefused(t *testing.T) {
	dir := newDir(t)
	l := open(t, dir)
	appendWants(t, l, line(t, "fnd-gone", 1), nil)
	appendWants(t, l, line(t, "fnd-a", 1), nil)
	appendWants(t, l, line(t, "fnd-a", 2), nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := segmentlog.Prune(dir, 1, review.MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders"}); !errors.Is(err, reviewlog.ErrPruned) {
		t.Errorf("open of a pruned log: %v, want ErrPruned", err)
	}
	if _, err := reviewlog.Read(dir); !errors.Is(err, reviewlog.ErrPruned) {
		t.Errorf("read of a pruned log: %v, want ErrPruned", err)
	}
}

func TestAFirstReviewIsTakenOnANewLog(t *testing.T) {
	l := open(t, newDir(t))
	appendWants(t, l, line(t, "fnd-new", 1), nil)
}

// signedLine is revision rev of a review of the finding id in acme/orders
// whose line names alice's key under issuer, with a signature nothing
// checks: the log binds authority by its kind and roster, and verifying a
// signature is its reader's.
func signedLine(t *testing.T, id string, rev int64, issuer string) []byte {
	t.Helper()
	keyID := "ed25519:" + strings.Repeat("ab", 32)
	r := review.Review{Tenant: "acme", Project: "orders", Author: "alice", Revision: rev, ReviewedAt: at, State: review.StateInReview,
		Alg: "ed25519", KeyID: keyID, Target: review.Target{FindingID: id, Verdict: "FINDING_VERDICT_SUSPECTED"}}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	l, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityRoster, Issuer: issuer, Subject: "alice", KeyID: keyID,
		RosterSerial: 1, RosterDigest: "sha256:" + strings.Repeat("0", 64), Signature: bytes.Repeat([]byte{1}, 64)})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestALogTakesReviewsOfItsFirstReviewsAuthorityOnly: a log whose first
// review is a claim takes no signed review, of that target or another, and
// one whose first review was signed under roster-a takes neither a claim nor
// a review signed under roster-b, before and after it is opened again.
func TestALogTakesReviewsOfItsFirstReviewsAuthorityOnly(t *testing.T) {
	claims := newDir(t)
	l := open(t, claims)
	appendWants(t, l, line(t, "fnd-a", 1), nil)
	appendWants(t, l, signedLine(t, "fnd-a", 2, "roster/roster-a"), reviewlog.ErrClaimed)
	appendWants(t, l, signedLine(t, "fnd-b", 1, "roster/roster-a"), reviewlog.ErrClaimed)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = open(t, claims)
	appendWants(t, l, signedLine(t, "fnd-a", 2, "roster/roster-a"), reviewlog.ErrClaimed)
	appendWants(t, l, line(t, "fnd-a", 2), nil)

	signed := newDir(t)
	l = open(t, signed)
	appendWants(t, l, signedLine(t, "fnd-a", 1, "roster/roster-a"), nil)
	appendWants(t, l, line(t, "fnd-a", 2), reviewlog.ErrSigned)
	appendWants(t, l, line(t, "fnd-b", 1), reviewlog.ErrSigned)
	appendWants(t, l, signedLine(t, "fnd-a", 2, "roster/roster-b"), reviewlog.ErrSigned)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l = open(t, signed)
	appendWants(t, l, line(t, "fnd-a", 2), reviewlog.ErrSigned)
	appendWants(t, l, signedLine(t, "fnd-a", 2, "roster/roster-a"), nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	wantRevisions(t, signed, 1, 2)
}

// TestALogMixingAuthoritiesIsDamaged: a line of another authority than the
// log's first, written past the writer, refuses the writer's open and a
// read.
func TestALogMixingAuthoritiesIsDamaged(t *testing.T) {
	cases := map[string][2][]byte{
		"a signed review after a claim":   {line(t, "fnd-a", 1), signedLine(t, "fnd-a", 2, "roster/roster-a")},
		"a claim after a signed review":   {signedLine(t, "fnd-a", 1, "roster/roster-a"), line(t, "fnd-b", 1)},
		"another roster after roster-a's": {signedLine(t, "fnd-a", 1, "roster/roster-a"), signedLine(t, "fnd-a", 2, "roster/roster-b")},
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			dir := newDir(t)
			l := open(t, dir)
			appendWants(t, l, lines[0], nil)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			writePast(t, dir, lines[1])
			if _, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders"}); !errors.Is(err, reviewlog.ErrDamaged) {
				t.Errorf("open: %v, want ErrDamaged", err)
			}
			if _, err := reviewlog.Read(dir); !errors.Is(err, reviewlog.ErrDamaged) {
				t.Errorf("read: %v, want ErrDamaged", err)
			}
		})
	}
}

// writePast appends raw to the live segment of the log in dir past its
// writer, as a hand edit would.
func writePast(t *testing.T, dir string, raw []byte) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, segmentlog.LiveName), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // G304: the test's own log
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAReviewOfAnotherProjectIsRefused(t *testing.T) {
	dir := newDir(t)
	l := open(t, dir)
	appendWants(t, l, line(t, "fnd-a", 1, "billing"), reviewlog.ErrBinding)
	appendWants(t, l, line(t, "fnd-a", 1), nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "billing"}); !errors.Is(err, recordlog.ErrBinding) {
		t.Errorf("the log opened for another project: %v, want recordlog.ErrBinding", err)
	}
}

// TestALineOfAnotherTenantOrProjectIsDamage: a review of another tenant or
// project, written past the writer, refuses the writer's open and a read.
func TestALineOfAnotherTenantOrProjectIsDamage(t *testing.T) {
	for name, edit := range map[string]func(*review.Review){
		"another project": func(r *review.Review) { r.Project = "billing" },
		"another tenant":  func(r *review.Review) { r.Tenant = "globex" },
	} {
		t.Run(name, func(t *testing.T) {
			dir := newDir(t)
			l := open(t, dir)
			appendWants(t, l, line(t, "fnd-a", 1), nil)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			r := review.Review{Tenant: "acme", Project: "orders", Author: "alice", Revision: 1, ReviewedAt: at, State: review.StateInReview,
				Target: review.Target{FindingID: "fnd-b", Verdict: "FINDING_VERDICT_SUSPECTED"}}
			edit(&r)
			body, err := r.Body()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
			if err != nil {
				t.Fatal(err)
			}
			writePast(t, dir, raw)
			if _, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders"}); !errors.Is(err, reviewlog.ErrDamaged) || !errors.Is(err, reviewlog.ErrBinding) {
				t.Errorf("open: %v, want ErrDamaged and ErrBinding", err)
			}
			if _, err := reviewlog.Read(dir); !errors.Is(err, reviewlog.ErrDamaged) || !errors.Is(err, reviewlog.ErrBinding) {
				t.Errorf("read: %v, want ErrDamaged and ErrBinding", err)
			}
		})
	}
}

func TestAMalformedLineIsRefusedUnwritten(t *testing.T) {
	l := open(t, newDir(t))
	raw := line(t, "fnd-a", 1)
	appendWants(t, l, raw[:len(raw)-1], review.ErrMalformed)
	appendWants(t, l, append([]byte(`{"x":1}`), '\n'), review.ErrMalformed)
	if m := l.Manifest(); m.Live.Lines != 0 || len(m.Segments) != 0 {
		t.Errorf("refused appends left %d lines and %d segments", m.Live.Lines, len(m.Segments))
	}
}

// TestALogWhoseRevisionsDoNotFollowIsDamaged: a line that skips a revision,
// or a first review past revision 1 in a log never pruned, written past the
// writer, refuses both the writer's open and a read.
func TestALogWhoseRevisionsDoNotFollowIsDamaged(t *testing.T) {
	for name, second := range map[string][]byte{"a skipped revision": line(t, "fnd-a", 3), "a first review at 2": line(t, "fnd-b", 2)} {
		t.Run(name, func(t *testing.T) {
			dir := newDir(t)
			l := open(t, dir)
			appendWants(t, l, line(t, "fnd-a", 1), nil)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			writePast(t, dir, second)
			if _, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders"}); !errors.Is(err, reviewlog.ErrDamaged) {
				t.Errorf("open: %v, want ErrDamaged", err)
			}
			if _, err := reviewlog.Read(dir); !errors.Is(err, reviewlog.ErrDamaged) {
				t.Errorf("read: %v, want ErrDamaged", err)
			}
		})
	}
}
