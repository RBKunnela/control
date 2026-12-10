//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
)

func reviewLine(t *testing.T, id string, rev int64) []byte {
	t.Helper()
	r := review.Review{Tenant: "tenant-a", Project: "project-a", Author: "alice", Revision: rev, State: review.StateInReview,
		ReviewedAt: time.Unix(1_800_000_000, 0).UTC(), Target: review.Target{FindingID: id, Verdict: "FINDING_VERDICT_SUSPECTED"}}
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	line, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func openReviews(t *testing.T, dir string) *reviewlog.Log {
	t.Helper()
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "tenant-a", Project: "project-a", SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func appendReview(t *testing.T, l *reviewlog.Log, id string, rev int64, want error) {
	t.Helper()
	if _, err := l.Append(context.Background(), reviewLine(t, id, rev)); want == nil && err != nil || want != nil && !errors.Is(err, want) {
		t.Fatalf("revision %d of %s: %v, want %v", rev, id, err, want)
	}
}

// TestARestoredReviewsLogKeepsItsRevisions: a reviews log of three
// revisions is backed up, then takes a fourth. Restored into a new
// directory, it holds revisions 1 to 3; the fourth, which the restore lost,
// is taken again over revision 3, one over the lost revision is refused, and
// a first review of a new target is taken, as no segment of the log is gone.
func TestARestoredReviewsLogKeepsItsRevisions(t *testing.T) {
	if review.MaxLineBytes > namedLineBound {
		t.Fatalf("a review's line bound %d is past the bound %d the gateway copies under", review.MaxLineBytes, namedLineBound)
	}
	base := t.TempDir()
	dir, backup, restored := filepath.Join(base, "log"), filepath.Join(base, "backup"), filepath.Join(base, "restored")
	l := openReviews(t, dir)
	for rev := int64(1); rev <= 3; rev++ {
		appendReview(t, l, "fnd-a", rev, nil)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "log", "backup", dir, backup)
	l = openReviews(t, dir)
	appendReview(t, l, "fnd-a", 4, nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "log", "restore", backup, restored)
	c, err := reviewlog.Read(restored)
	if err != nil || len(c.Lines) != 3 || c.Lines[0].Review.Revision != 1 || c.Lines[2].Review.Revision != 3 {
		t.Fatalf("the restored log: %d lines, %v; want revisions 1 to 3", len(c.Lines), err)
	}
	l = openReviews(t, restored)
	defer func() { _ = l.Close() }()
	appendReview(t, l, "fnd-a", 5, reviewlog.ErrUnknownBase)
	appendReview(t, l, "fnd-a", 4, nil)
	appendReview(t, l, "fnd-a", 4, reviewlog.ErrConflict)
	appendReview(t, l, "fnd-new", 1, nil)
}

// TestAReviewsLogIsNeverPruned: prune refuses a reviews log, saying why, and
// leaves every segment and review of it, which its writer opens again.
func TestAReviewsLogIsNeverPruned(t *testing.T) {
	if reviewsLogKind != reviewlog.LogKind {
		t.Fatalf("prune refuses kind %q, and a reviews log is of kind %q", reviewsLogKind, reviewlog.LogKind)
	}
	dir := filepath.Join(t.TempDir(), "log")
	l := openReviews(t, dir)
	for rev := int64(1); rev <= 3; rev++ {
		appendReview(t, l, "fnd-a", rev, nil)
	}
	before := l.Manifest()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), []string{"prune", "--through", "1", dir}, &stdout, &stderr)
	if status != exitFail || !strings.Contains(stderr.String(), "a reviews log is never pruned: a review's revision needs every review before it") {
		t.Fatalf("prune of a reviews log: %d, %q %q; want it refused", status, stdout.String(), stderr.String())
	}
	l = openReviews(t, dir)
	defer func() { _ = l.Close() }()
	if after := l.Manifest(); len(after.Segments) != len(before.Segments) || len(before.Segments) == 0 {
		t.Errorf("the log had %d segments before the refused prune and %d after", len(before.Segments), len(after.Segments))
	}
	if _, pruned := l.Manifest().Counts(); pruned != 0 {
		t.Errorf("the refused prune pruned %d segment(s)", pruned)
	}
	appendReview(t, l, "fnd-a", 4, nil)
}
