package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reviewlog"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/segmentlog"
)

// storedReviewLines is every line of the reviews log in dir as its files
// hold it, without its newline.
func storedReviewLines(t *testing.T, dir string) [][]byte {
	t.Helper()
	var lines [][]byte
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own log
		if err != nil {
			return err
		}
		for _, l := range bytes.Split(raw, []byte("\n")) {
			if bytes.HasPrefix(l, []byte(`{"authority":`)) {
				lines = append(lines, l)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// TestIncidentExportCopiesWhatASignedReviewLineHolds: alice's signed review
// is carried with the roster authority, issuer, subject, key and serial its
// line names, the log's id and the line's digest as the file holds it, and
// no word saying the export verified the signature or the grant, which it
// does not.
func TestIncidentExportCopiesWhatASignedReviewLineHolds(t *testing.T) {
	tr := newSignedReviewTree(t)
	if code, out, errOut := tr.signedReview(t, "alice", "0"); code != exitOK {
		t.Fatal(out, errOut)
	}
	stored := storedReviewLines(t, tr.reviews)
	if len(stored) != 1 {
		t.Fatalf("the reviews log holds %d line(s), want 1", len(stored))
	}
	code, stdout, stderr := invoke(t, "incident", "export", "--tenant", "acme", "--project", "orders", "--finding", fid(1),
		"--findings", tr.findings, "--reviews", tr.reviews)
	p := readIncident(t, code, stdout, stderr)
	wantStates(t, p, map[string]string{"reviews": "complete"})
	if len(p.Reviews) != 1 {
		t.Fatalf("reviews %+v, want alice's one", p.Reviews)
	}
	wantRecordOfLine(t, p.Reviews[0], stored[0], readLines(t, tr.reviews).LogID)
	for _, word := range []string{"verified", "authenticated", "signature"} {
		if strings.Contains(stdout, word) {
			t.Errorf("the package says %q of a review it did not verify:\n%s", word, stdout)
		}
	}
}

// wantRecordOfLine holds r to alice's signed line as stored in the log of
// logID: its roster authority, the line's digest and the log's id.
func wantRecordOfLine(t *testing.T, r incident.ReviewRecord, stored []byte, logID string) {
	t.Helper()
	alice := policykey.KeyID(publicHalf(signedKey("alice")))
	if r.Authority != "roster" || r.Roster == nil || r.Roster.Issuer != "roster/roster-a" || r.Roster.Subject != "alice" ||
		r.Roster.KeyID != alice || r.Roster.RosterSerial != 1 || !strings.HasPrefix(r.Roster.RosterDigest, "sha256:") {
		t.Errorf("the review's authority %q, roster %+v; want roster/roster-a serial 1 naming alice's key", r.Authority, r.Roster)
	}
	if r.LineDigest != review.LineDigest(stored) {
		t.Errorf("line digest %q, want the digest of the line as stored, %q", r.LineDigest, review.LineDigest(stored))
	}
	if r.LogID != logID || !strings.HasPrefix(logID, "log-") {
		t.Errorf("log id %q, want the reviews log's own, %q", r.LogID, logID)
	}
}

// TestIncidentExportRefusesAPrunedReviewsLog: a reviews log whose manifest
// names a pruned segment refuses the export, which writes nothing, though
// the same log before the prune is read complete.
func TestIncidentExportRefusesAPrunedReviewsLog(t *testing.T) {
	tr := newIncidentTree(t)
	sealClaims(t, tr.reviews, 2, 3)
	p := tr.read(t, "--finding", fid(1))
	wantStates(t, p, map[string]string{"reviews": "complete"})
	if _, err := segmentlog.Prune(tr.reviews, 1, review.MaxLineBytes, time.Now); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := tr.export(t, "--finding", fid(1))
	wantStatus(t, "an export of a pruned reviews log", code, exitFail, stdout, stderr, "--reviews ", reviewlog.ErrPruned.Error())
	if stdout != "" {
		t.Errorf("an export refused for a pruned reviews log wrote a package: %q", stdout)
	}
}

// sealClaims appends to the reviews log in dir, of acme/orders, a claimed
// first review of each finding numbered ns, each sealing the segment before
// it.
func sealClaims(t *testing.T, dir string, ns ...int) {
	t.Helper()
	l, err := reviewlog.Open(reviewlog.Config{Dir: dir, Tenant: "acme", Project: "orders", SegmentBytes: 1, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range ns {
		r := review.Review{Tenant: "acme", Project: "orders", Author: "alice", Revision: 1, State: review.StateOpen,
			ReviewedAt: time.Unix(1_800_000_000, 0).UTC(), Target: review.Target{FindingID: fid(n), Verdict: "FINDING_VERDICT_CONFIRMED"}}
		body, err := r.Body()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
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
