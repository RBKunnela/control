//go:build unix

package notify

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/core/approval"
)

// The times of every hold here: requested, then expiring 15 minutes later.
var (
	heldAt      = time.Date(2026, time.December, 9, 9, 45, 0, 0, time.UTC)
	heldExpires = heldAt.Add(15 * time.Minute)
)

const heldBundle approval.BundleDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

// heldDir is an approvals directory a running plane holds, with a pending
// call for each id.
func heldDir(t *testing.T, ids ...string) string {
	t.Helper()
	dir, p := heldPlane(t, ids...)
	t.Cleanup(func() { mustDo(t, p.Close()) })
	return dir
}

// heldPlane is an approvals directory holding a pending call for each id,
// and the plane that holds it.
func heldPlane(t *testing.T, ids ...string) (string, *approvals.Plane) {
	t.Helper()
	dir := ownerDir(t)
	p, err := approvals.OpenPlane(dir)
	mustDo(t, err)
	for _, id := range ids {
		env := &controlv1.ActionEnvelope{
			SchemaVersion: "1.0", RequestId: "req-" + id, TenantId: "tenant-1", ProjectId: "proj-1", Environment: "prod",
			Principal: &controlv1.Principal{Id: "user-1", Type: "user", TenantId: "tenant-1"},
			Agent:     &controlv1.Agent{Id: "agent-1", Framework: "cli"},
			Action:    &controlv1.Action{Kind: "tool.call", Name: "refund", Protocol: "mcp", Effect: controlv1.EffectClass_EFFECT_CLASS_TRANSACT, Provider: "payments"},
			Resource:  &controlv1.Resource{Type: "payment", Id: "pay-9", TenantId: "tenant-1", Environment: "prod"},
			Arguments: &controlv1.Arguments{RedactedPreview: "amount-1250-card-4242", RedactionProfile: "default"},
		}
		digest, binding, err := approval.Bind(env, []byte(`{"amount_minor":1250}`), heldBundle)
		mustDo(t, err)
		mustDo(t, p.Hold(t.Context(), approvals.Hold{
			Approval: &controlv1.Approval{
				SchemaVersion: "1.0", ApprovalId: id, RequestId: "req-" + id, ActionDigest: string(digest),
				PolicyBundleDigest: string(heldBundle), State: controlv1.ApprovalState_APPROVAL_STATE_PENDING,
				RequestedAt: timestamppb.New(heldAt), ExpiresAt: timestamppb.New(heldExpires),
			},
			Binding: binding, Envelope: env,
			Decision: &controlv1.Decision{SchemaVersion: "1.0", DecisionId: "dec-" + id, RequestId: "req-" + id,
				Verdict: controlv1.Verdict_VERDICT_REQUIRE_APPROVAL},
		}, heldAt))
	}
	return dir, p
}

// asAnotherAccount stands in for an account that may write nothing under
// the approvals directory, so the rest of a held run can be reached here;
// the two-account test runs the real judge.
func asAnotherAccount(t *testing.T) {
	t.Helper()
	prior := writable
	writable = func(string, fs.FileInfo) (bool, error) { return false, nil }
	t.Cleanup(func() { writable = prior })
}

// heldOptions run the helper on r's findings and dir's held calls at now.
func (r rig) heldOptions(init bool, dir string, now time.Time) Options {
	o := r.options(init)
	o.Format, o.HeldDir, o.Now = FormatNotice, dir, func() time.Time { return now }
	return o
}

func (r rig) heldDelivered(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.state, "held-delivered.jsonl"))
	mustDo(t, err)
	return string(b)
}

// TestAHeldCallIsDeliveredOnceAsANotice: a pending call reaches the program
// as a held notice carrying no argument, marked in the held list alone; the
// next run hands it nothing.
func TestAHeldCallIsDeliveredOnceAsANotice(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	r := newRig(t)
	s := r.run(t, r.heldOptions(true, dir, heldAt.Add(5*time.Minute)))
	wantSummary(t, s, 1, 0, 0, 0)
	wantWaitingNotice(t, r.received(t))
	if held, findings := r.heldDelivered(t), r.delivered(t); held != `"WAITING:held"`+"\n" || findings != "" {
		t.Errorf("the held list holds %q and the findings list %q", held, findings)
	}
	before := r.received(t)
	wantSummary(t, r.run(t, r.heldOptions(false, dir, heldAt.Add(6*time.Minute))), 0, 1, 0, 0)
	if r.received(t) != before {
		t.Error("a delivered held call was delivered again")
	}
}

// wantWaitingNotice holds got to the WAITING call's notice, every member
// but the digest spelled out, and to carrying none of the call's arguments.
func wantWaitingNotice(t *testing.T, got string) {
	t.Helper()
	n, err := ReadNotice([]byte(got))
	want := Notice{Kind: NoticeKind, NoticeID: "ntc-a279c523cc6dfb79a0a58a2f962ba8e8", Source: SourceHeld,
		TenantID: "tenant-1", ProjectID: "proj-1", ApprovalID: "WAITING", ActionDigest: n.ActionDigest,
		ToolName: "refund", Principal: "user-1", ExpiresAt: "2026-12-09T10:00:00Z"}
	if err != nil || n != want || !strings.HasPrefix(n.ActionDigest, "sha256:") {
		t.Errorf("the program was handed %q: %+v, %v", got, n, err)
	}
	if strings.Contains(got, "amount") || strings.Contains(got, "4242") {
		t.Errorf("the notice carries the call's arguments: %q", got)
	}
}

// TestAnAnsweredOrExpiredHoldGetsNoNotice: an answered call is left alone;
// a pending call is due one second before its expiry and not at it.
func TestAnAnsweredOrExpiredHoldGetsNoNotice(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "ANSWERED", "WAITING")
	a, err := approvals.OpenApprover(dir)
	mustDo(t, err)
	_, err = a.Answer(t.Context(), "ANSWERED", controlv1.ApprovalState_APPROVAL_STATE_APPROVED, "duty-officer", "", heldAt.Add(time.Minute))
	mustDo(t, errors.Join(err, a.Close()))

	r := newRig(t)
	s := r.run(t, r.heldOptions(true, dir, heldExpires))
	wantSummary(t, s, 0, 0, 0, 0)
	if s.Answered != 1 || s.Expired != 1 || r.received(t) != "" {
		t.Errorf("at the expiry: %+v, handed %q; want one answered, one expired, nothing handed", s, r.received(t))
	}
	s = r.run(t, r.heldOptions(false, dir, heldExpires.Add(-time.Second)))
	wantSummary(t, s, 1, 0, 0, 0)
	if s.Answered != 1 || s.Expired != 0 || !strings.Contains(r.received(t), `"approval_id":"WAITING"`) || strings.Contains(r.received(t), "ANSWERED") {
		t.Errorf("a second before the expiry: %+v, handed %q", s, r.received(t))
	}
}

// TestAHoldThatCannotBeReadIsAFailure: a record that does not decode, and a
// pending call whose projection is gone, are each a Failure, never skipped,
// and the readable call beside them is still delivered.
func TestAHoldThatCannotBeReadIsAFailure(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "BROKEN", "NOVIEW", "WAITING")
	mustDo(t, os.WriteFile(filepath.Join(dir, "BROKEN.0-held.rec"), []byte("not a record"), 0o600))
	mustDo(t, os.Remove(filepath.Join(dir, "NOVIEW.view.json")))
	r := newRig(t)
	s := r.run(t, r.heldOptions(true, dir, heldAt.Add(time.Minute)))
	wantSummary(t, s, 1, 0, 2, 0)
	keys := map[string]bool{}
	for _, f := range s.Failures {
		keys[f.Key] = errors.Is(f.Err, ErrHeld)
	}
	if !keys["BROKEN.0-held.rec"] || !keys["NOVIEW:held"] {
		t.Errorf("failures %+v, want BROKEN.0-held.rec and NOVIEW:held, each ErrHeld", s.Failures)
	}
	if got := r.heldDelivered(t); got != `"WAITING:held"`+"\n" {
		t.Errorf("the held list holds %q", got)
	}
}

// TestADirectoryThisAccountMayWriteRefusesTheStart: the account that owns
// the approvals directory approves under the directory authority, so a run
// as that account is refused naming the directory, creates no state and
// hands nothing; a record the account may write is refused by its own path.
func TestADirectoryThisAccountMayWriteRefusesTheStart(t *testing.T) {
	dir := heldDir(t, "WAITING")
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	_, err := Run(t.Context(), r.heldOptions(true, dir, heldAt.Add(time.Minute)))
	if !errors.Is(err, ErrHeldWritable) || !strings.Contains(err.Error(), dir) {
		t.Errorf("Run as the directory's owner = %v, want ErrHeldWritable naming %s", err, dir)
	}
	if entries, rerr := os.ReadDir(r.state); rerr != nil || len(entries) != 0 || r.received(t) != "" {
		t.Errorf("the refused run left %d state entries (%v) and handed %q", len(entries), rerr, r.received(t))
	}

	record := filepath.Join(dir, "WAITING.0-held.rec")
	prior := writable
	writable = func(path string, _ fs.FileInfo) (bool, error) { return path == record, nil }
	t.Cleanup(func() { writable = prior })
	_, err = Run(t.Context(), r.heldOptions(true, dir, heldAt.Add(time.Minute)))
	if !errors.Is(err, ErrHeldWritable) || !strings.Contains(err.Error(), record) {
		t.Errorf("Run with a writable record = %v, want ErrHeldWritable naming %s", err, record)
	}
}

// TestTheHeldListStartsBesideAStartedFindingsList: a state started for
// findings alone refuses a held run until init, which starts the held list
// and keeps what the findings list holds.
func TestTheHeldListStartsBesideAStartedFindingsList(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	wantSummary(t, r.run(t, r.options(true)), 1, 0, 0, 0)
	_, err := Run(t.Context(), r.heldOptions(false, dir, heldAt.Add(time.Minute)))
	wantIs(t, "a held run on a state without the held list", err, ErrNotInitialised)
	s := r.run(t, r.heldOptions(true, dir, heldAt.Add(time.Minute)))
	wantSummary(t, s, 1, 1, 0, 0)
	if got := r.delivered(t); got != keyA {
		t.Errorf("init changed the findings list to %q", got)
	}
	_, err = Run(t.Context(), r.heldOptions(true, dir, heldAt.Add(time.Minute)))
	wantIs(t, "init over both lists", err, ErrInitialised)
	o := r.options(false)
	o.HeldDir = dir
	if _, err := Run(t.Context(), o); !errors.Is(err, ErrOptions) {
		t.Errorf("held calls handed as record lines: %v, want ErrOptions", err)
	}
}
