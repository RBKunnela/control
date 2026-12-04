package main

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/core/approval"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/gateway"
	"github.com/guardana/control/internal/holdjournal"
)

// TestTheJournalKeepsTheLinkOfAHoldAcrossARestart: the digest the pipeline
// files with a hold is the one a plane opened on the same directory reads
// back, so the trail it closes links to the line the first plane sealed.
func TestTheJournalKeepsTheLinkOfAHoldAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	minted := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	digest := evidence.LineDigest([]byte(`{"eventId":"evt-1"}`))
	entry := gateway.HoldEntry{
		SchemaVersion:  "1.1",
		State:          gateway.HoldHeld,
		IDs:            evidence.IDs{RequestID: "req-1", RunID: "run-1", ProjectID: "proj-1", TenantID: "tenant-1"},
		LastEventID:    "evt-1",
		LastLineDigest: digest,
		Binding:        approval.Binding("sha256:aaaa|sha256:bbbb"),
		Approval: &controlv1.Approval{
			SchemaVersion: "1.0", ApprovalId: "appr-1", RequestId: "req-1",
			State:       controlv1.ApprovalState_APPROVAL_STATE_PENDING,
			RequestedAt: timestamppb.New(minted), ExpiresAt: timestamppb.New(minted.Add(15 * time.Minute)),
		},
		Expires: minted.Add(15 * time.Minute),
	}
	first, err := holdjournal.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&holdJournal{journal: first}).Record(context.Background(), entry); err != nil {
		t.Fatalf("the hold was not filed: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := holdjournal.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	listing, err := (&holdJournal{journal: again}).List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Held) != 1 || listing.Unreadable != 0 {
		t.Fatalf("the restarted plane reads %+v", listing)
	}
	if got := listing.Held[0]; got.LastLineDigest != digest || got.SchemaVersion != "1.1" || got.LastEventID != "evt-1" {
		t.Errorf("the restarted plane reads the hold at %q, %q, version %s; want evt-1, %q, 1.1", got.LastEventID, got.LastLineDigest, got.SchemaVersion, digest)
	}
}
