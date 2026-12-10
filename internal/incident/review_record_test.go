package incident_test

import (
	"bytes"
	"testing"

	"github.com/guardana/control/internal/incident"
	"github.com/guardana/control/internal/reviewlog/review"
)

// TestAReviewRecordCopiesItsLine: a claimed review and one whose line names
// a roster are each carried with the authority, roster issuer, subject, key,
// serial and digest the line names, the log's id and the line's digest, and
// never with the line's signature.
func TestAReviewRecordCopiesItsLine(t *testing.T) {
	in := fullInput()
	signed := reviewOf("f-1", 2)
	signed.Authority = review.Authority{Kind: review.AuthorityRoster, Issuer: "roster/roster-a", Subject: "alice", KeyID: "ed25519-alice",
		RosterSerial: 7, RosterDigest: "sha256:roster-7", Signature: []byte(canary + "-signature")}
	signed.Digest = "sha256:line-of-f-1-revision-2"
	in.Reviews.Lines = append(in.Reviews.Lines, signed)
	b := mustExport(t, in)
	if bytes.Contains(b, []byte(canary)) {
		t.Fatalf("the package carries a line's signature or body:\n%s", b)
	}
	p := mustRead(t, b)
	if len(p.Reviews) != 2 {
		t.Fatalf("reviews %+v, want f-1's two", p.Reviews)
	}
	claimed, roster := p.Reviews[0], p.Reviews[1]
	if claimed.Authority != "claim" || claimed.Roster != nil || claimed.LogID != "log-of-reviews" || claimed.LineDigest != "sha256:line-of-f-1" {
		t.Errorf("the claimed review %+v", claimed)
	}
	wantRosterRecord(t, roster)
}

// wantRosterRecord holds r to the line TestAReviewRecordCopiesItsLine names
// under roster-a serial 7.
func wantRosterRecord(t *testing.T, r incident.ReviewRecord) {
	t.Helper()
	want := incident.Roster{Issuer: "roster/roster-a", Subject: "alice", KeyID: "ed25519-alice", RosterSerial: 7, RosterDigest: "sha256:roster-7"}
	if r.Authority != "roster" || r.Roster == nil || *r.Roster != want {
		t.Errorf("the roster review's authority %q, roster %+v; want %+v", r.Authority, r.Roster, want)
	}
	if r.LogID != "log-of-reviews" || r.LineDigest != "sha256:line-of-f-1-revision-2" || r.Revision != 2 {
		t.Errorf("the roster review %+v", r)
	}
}
