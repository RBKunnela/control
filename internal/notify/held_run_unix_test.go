//go:build unix

package notify

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/findinglog"
)

// TestAHoldAnsweredDuringTheRunGetsNoNotice: the hold is listed pending,
// then rejected while the finding's notice is being posted; the run judges
// it again before its own notice and posts nothing for it.
func TestAHoldAnsweredDuringTheRunGetsNoNotice(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	var mu sync.Mutex
	var held []string
	rc := &receiver{answer: func(int, http.ResponseWriter) {}}
	port := serve(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rc.ServeHTTP(w, req)
		rc.mu.Lock()
		body := rc.bodies[len(rc.bodies)-1]
		rc.mu.Unlock()
		if !strings.Contains(body, `"source":"finding"`) {
			mu.Lock()
			held = append(held, body)
			mu.Unlock()
			return
		}
		a, err := approvals.OpenApprover(dir)
		if err != nil {
			t.Errorf("open approver: %v", err)
			return
		}
		_, err = a.Answer(context.Background(), "WAITING", controlv1.ApprovalState_APPROVAL_STATE_REJECTED, "ops", "no", heldAt.Add(2*time.Minute))
		if err = errors.Join(err, a.Close()); err != nil {
			t.Errorf("answer: %v", err)
		}
	}))
	o := r.webhookOptions(true, Webhook{URL: "http://127.0.0.1:" + port + "/"})
	o.HeldDir, o.Now = dir, func() time.Time { return heldAt.Add(5 * time.Minute) }
	s := r.run(t, o)
	wantSummary(t, s, 1, 0, 0, 0)
	mu.Lock()
	defer mu.Unlock()
	if len(held) != 0 || s.Answered != 1 {
		t.Errorf("a hold answered before its notice: posted %q, %+v; want nothing posted and one answered", held, s)
	}
}

// TestAHoldThatExpiresDuringTheRunGetsNoNotice: the clock reads a second
// before the expiry when the listing is judged and the expiry when the hold
// is judged again, so the hold is counted expired and nothing is handed.
func TestAHoldThatExpiresDuringTheRunGetsNoNotice(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	r := newRig(t)
	o := r.heldOptions(true, dir, heldExpires)
	readings := 0
	o.Now = func() time.Time {
		readings++
		if readings == 1 {
			return heldExpires.Add(-time.Second)
		}
		return heldExpires
	}
	s := r.run(t, o)
	wantSummary(t, s, 0, 0, 0, 0)
	if s.Expired != 1 || r.received(t) != "" {
		t.Errorf("a hold expiring between its judgements: %+v, handed %q", s, r.received(t))
	}
}

// TestNoHeldCallIsAnnouncedWhileThePlaneIsStopped: with no plane holding
// the directory a pending call may already be answered in the plane's
// inbox, so nothing is handed and the run fails once, naming the directory;
// the findings are still delivered.
func TestNoHeldCallIsAnnouncedWhileThePlaneIsStopped(t *testing.T) {
	asAnotherAccount(t)
	dir, p := heldPlane(t, "WAITING")
	mustDo(t, p.Close())
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	s := r.run(t, r.heldOptions(true, dir, heldAt.Add(time.Minute)))
	wantSummary(t, s, 1, 0, 1, 0)
	if len(s.Failures) != 1 || s.Failures[0].Key != dir || !errors.Is(s.Failures[0].Err, ErrPlaneStopped) {
		t.Errorf("failures %+v, want one ErrPlaneStopped naming %s", s.Failures, dir)
	}
	if got := r.received(t); strings.Contains(got, `"source":"held"`) || !strings.Contains(got, idA) {
		t.Errorf("handed %q, want the finding alone", got)
	}
	if got := r.heldDelivered(t); got != "" {
		t.Errorf("the held list holds %q", got)
	}
}

// TestAFindingsErrorStillAnnouncesTheHeldCalls: a findings log the state
// does not know stops the findings source with ErrOtherLog, and the pending
// hold is still announced and marked.
func TestAFindingsErrorStillAnnouncesTheHeldCalls(t *testing.T) {
	asAnotherAccount(t)
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	wantSummary(t, r.run(t, r.heldOptions(true, heldDir(t), heldAt.Add(time.Minute))), 1, 0, 0, 0)
	other := newRig(t)
	other.write(t, finding(idB, confirmed, alert))
	o := r.heldOptions(false, heldDir(t, "WAITING"), heldAt.Add(time.Minute))
	o.FindingsDir = other.findings
	s, err := Run(t.Context(), o)
	if !errors.Is(err, ErrOtherLog) {
		t.Errorf("Run = %v, want ErrOtherLog", err)
	}
	wantSummary(t, s, 1, 0, 0, 0)
	if !s.HeldRead || !strings.Contains(r.received(t), `"approval_id":"WAITING"`) || strings.Contains(r.received(t), idB) {
		t.Errorf("after the findings error: %+v, handed %q; want the hold alone", s, r.received(t))
	}
	if got := r.heldDelivered(t); got != `"WAITING:held"`+"\n" {
		t.Errorf("the held list holds %q", got)
	}
}

// TestAHeldRunRefusesAnIdentityItCannotJudge: root, and a process whose
// effective and real user or group ids differ, are refused before anything
// is read or handed, naming the directory.
func TestAHeldRunRefusesAnIdentityItCannotJudge(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	prior := processIDs
	t.Cleanup(func() { processIDs = prior })
	for name, id := range map[string]ids{
		"root":                   {0, 0, 20, 20},
		"root by its euid alone": {0, 501, 20, 20},
		"a set-uid process":      {501, 502, 20, 20},
		"a set-gid process":      {501, 501, 20, 21},
	} {
		processIDs = func() ids { return id }
		r := newRig(t)
		r.write(t, finding(idA, confirmed, alert))
		_, err := Run(t.Context(), r.heldOptions(true, dir, heldAt.Add(time.Minute)))
		if !errors.Is(err, ErrHeldWritable) || !strings.Contains(err.Error(), dir) || r.received(t) != "" {
			t.Errorf("%s: Run = %v, handed %q; want ErrHeldWritable naming %s and nothing handed", name, err, r.received(t), dir)
		}
	}
	processIDs = func() ids { return ids{501, 501, 20, 20} }
	r := newRig(t)
	wantSummary(t, r.run(t, r.heldOptions(true, dir, heldAt.Add(time.Minute))), 1, 0, 0, 0)
}

// TestAFindingIsCarriedByTheIdentifierRule: a tenant id of 300 bytes and a
// procedure id beyond ASCII are delivered in their notice; a rule id of
// 1025 bytes fails by its key and member, on this run and the next.
func TestAFindingIsCarriedByTheIdentifierRule(t *testing.T) {
	r := newRig(t)
	r.findings = ownerDir(t)
	tenant := strings.Repeat("t", 300)
	l, err := findinglog.Open(findinglog.Config{Dir: r.findings, Tenant: tenant, Project: "project-a"})
	mustDo(t, err)
	carried, refused := finding(idA, confirmed, alert), finding(idB, confirmed, alert)
	for _, f := range []*findingv1alpha1.FindingRecord{carried, refused} {
		f.TenantId = tenant
		f.Procedure.ProcedureId = "zwrot-płatności"
	}
	refused.Finding.RuleId = strings.Repeat("r", 1025)
	rep := report()
	rep.TenantId, rep.Procedure.ProcedureId = tenant, "zwrot-płatności"
	_, err = l.Write(t.Context(), []*findingv1alpha1.FindingRecord{carried, refused}, rep)
	mustDo(t, errors.Join(err, l.Close()))
	o := r.options(true)
	o.Format = FormatNotice
	for run := range 2 {
		s := r.run(t, o)
		wantSummary(t, s, 1-run, run, 1, 0)
		if len(s.Failures) != 1 || s.Failures[0].Key != idB+":FINDING_VERDICT_CONFIRMED" ||
			!errors.Is(s.Failures[0].Err, ErrNotice) || !strings.Contains(s.Failures[0].Err.Error(), `"rule_id"`) {
			t.Errorf("run %d: failures %+v, want %s refused over rule_id", run+1, s.Failures, idB)
		}
		o.Init = false
	}
	n, err := ReadNotice([]byte(r.received(t)))
	if err != nil || n.TenantID != tenant || n.ProcedureID != "zwrot-płatności" || n.FindingID != idA {
		t.Errorf("handed %q: %+v, %v", r.received(t), n, err)
	}
}
