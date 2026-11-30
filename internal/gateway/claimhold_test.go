package gateway_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/gateway"
)

// claimEdits are the ways a claim's record can name another hold than the
// one it is filed for, each beside the record of the hold's own.
var claimEdits = map[string]func(*gateway.Claim){
	"another tenant":          func(c *gateway.Claim) { c.Tenant = "tenant-2" },
	"another project":         func(c *gateway.Claim) { c.Project = "proj-2" },
	"the signed authority":    func(c *gateway.Claim) { c.Authority = gateway.AuthoritySigned },
	"a record naming nothing": func(c *gateway.Claim) { c.Authority, c.Tenant, c.Project = "", "", "" },
}

// TestAClaimOfAnotherHoldIsUnreadable: under the directory kind, alice's
// approval of the hold counts only while the record it was read from names
// the hold's tenant, project and the directory authority. One that names
// another, or nothing as a 2.0 record does, is no answer the plane can judge:
// the retry is INDETERMINATE and the hold stays, a restart closes it
// APPROVAL_STATE_UNKNOWN, and the plane counts it as another hold's. The
// same claim naming the hold's own runs, and closes APPROVAL_NOT_RESUMED.
func TestAClaimOfAnotherHoldIsUnreadable(t *testing.T) {
	cases := map[string]func(*gateway.Claim){"the hold's own": nil}
	for name, edit := range claimEdits {
		cases[name] = edit
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			r := newAuthorityRig(t, gateway.AuthorityDirectory, "alice")
			c := gateway.Claim{Approval: claimOf(r.requested, "alice"), Authority: gateway.AuthorityDirectory, Tenant: holdTenant, Project: holdProject}
			if edit != nil {
				edit(&c)
			}
			r.box.claimAs(r.requested.GetApprovalId(), c)

			r.h.clock.set(base().Add(2 * time.Minute))
			again := retry(t, "req-9")
			d := r.h.admit(again, refundArgs())
			want, counted := "indeterminate", uint64(1)
			if edit == nil {
				want, counted = "runs", 0
			}
			if got := r.outcomeOf(d); got != want {
				t.Fatalf("the retry came to %s (action %d, %v); want %s", got, d.Action, d.Decision.GetReasonCodes(), want)
			}
			if got := r.h.p.Stats().Answers[gateway.AnswerOtherHold]; got != counted {
				t.Errorf("the plane counted %d answer(s) of another hold, want %d", got, counted)
			}
			if edit == nil {
				return
			}
			r.expectReconciled("APPROVAL_STATE_UNKNOWN")
		})
	}
	t.Run("the hold's own, after a restart", func(t *testing.T) {
		r := newAuthorityRig(t, gateway.AuthorityDirectory, "alice")
		r.arrange("alice")
		r.expectReconciled("APPROVAL_NOT_RESUMED")
	})
}

// TestAnotherHoldsClaimIsCountedWhateverStandsBesideIt: a claim of another
// hold leaves the retry INDETERMINATE and is counted once, beside the hold's
// own claim, two of them, or one in no state it names, in either order.
func TestAnotherHoldsClaimIsCountedWhateverStandsBesideIt(t *testing.T) {
	for name, kinds := range map[string][]string{
		"the hold's own, then another hold's":           {"own", "other"},
		"another hold's, then the hold's own":           {"other", "own"},
		"the hold's own twice, then another hold's":     {"own", "own", "other"},
		"one in no state it names, then another hold's": {"unnamed", "other"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newAuthorityRig(t, gateway.AuthorityDirectory, "alice")
			good := gateway.Claim{Approval: claimOf(r.requested, "alice"), Authority: gateway.AuthorityDirectory, Tenant: holdTenant, Project: holdProject}
			for _, k := range kinds {
				c := good
				switch k {
				case "other":
					c.Tenant = "tenant-2"
				case "unnamed":
					c.Approval = proto.CloneOf(c.Approval)
					c.Approval.State = controlv1.ApprovalState(99)
				}
				r.box.claimAs(r.requested.GetApprovalId(), c)
			}

			r.h.clock.set(base().Add(2 * time.Minute))
			d := r.h.admit(retry(t, "req-9"), refundArgs())
			if got := r.outcomeOf(d); got != "indeterminate" {
				t.Fatalf("the retry came to %s (action %d, %v); want indeterminate", got, d.Action, d.Decision.GetReasonCodes())
			}
			if got := r.h.p.Stats().Answers[gateway.AnswerOtherHold]; got != 1 {
				t.Errorf("the plane counted %d answer(s) of another hold, want 1", got)
			}
		})
	}
}

// TestAMemoryClaimOfAnotherHoldIsUnreadable: under memory the store hands
// back each claim naming the tenant and project of the envelope it holds and
// the directory kind. An approval held there under the plane's approval and
// request ids for an envelope of another tenant or project is no answer the
// plane can judge: the retry is INDETERMINATE, counted as another hold's.
// The same approval held for the plane's own envelope runs.
func TestAMemoryClaimOfAnotherHoldIsUnreadable(t *testing.T) {
	for name, c := range map[string]struct {
		edit    func(*controlv1.ActionEnvelope)
		want    string
		counted uint64
	}{
		"the hold's own":  {nil, "runs", 0},
		"another tenant":  {func(e *controlv1.ActionEnvelope) { e.TenantId = "tenant-2" }, "indeterminate", 1},
		"another project": {func(e *controlv1.ActionEnvelope) { e.ProjectId = "proj-2" }, "indeterminate", 1},
	} {
		t.Run(name, func(t *testing.T) {
			answers := &gateway.MemoryApprovals{}
			h := build(t, modeEnforce, snapshot(t, approveRefunds), func(cfg *gateway.Config) {
				cfg.Authority, cfg.AuthorityKind = answers, gateway.AuthorityDirectory
			})
			id := hold(t, h).Pending.ApprovalID
			binding, ok := h.store.BindingOf(id)
			if !ok {
				t.Fatal("the store keeps no binding for the hold")
			}
			helds, err := h.store.Find(context.Background(), binding, base())
			if err != nil || len(helds) != 1 {
				t.Fatalf("the plane's hold: %v, %v", helds, err)
			}
			held := helds[0]
			if held.Envelope.GetTenantId() != holdTenant || held.Envelope.GetProjectId() != holdProject {
				t.Fatalf("the hold is of %s/%s, not %s/%s", held.Envelope.GetTenantId(), held.Envelope.GetProjectId(), holdTenant, holdProject)
			}
			held.Envelope = proto.CloneOf(held.Envelope)
			if c.edit != nil {
				c.edit(held.Envelope)
			}
			if err := answers.Hold(context.Background(), held, base()); err != nil {
				t.Fatal(err)
			}
			if err := answers.Answer(id, approved, "alice", "checked", base().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}

			h.clock.set(base().Add(2 * time.Minute))
			d := h.admit(retry(t, "req-9"), refundArgs())
			r := &authorityRig{t: t, h: h, requested: held.Approval}
			if got := r.outcomeOf(d); got != c.want {
				t.Fatalf("the retry came to %s (action %d, %v); want %s", got, d.Action, d.Decision.GetReasonCodes(), c.want)
			}
			if got := h.p.Stats().Answers[gateway.AnswerOtherHold]; got != c.counted {
				t.Errorf("the plane counted %d answer(s) of another hold, want %d", got, c.counted)
			}
		})
	}
}
