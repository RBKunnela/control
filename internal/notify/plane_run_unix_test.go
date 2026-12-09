//go:build unix

package notify

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/guardana/control/internal/approvals"
)

// heldPosts is a webhook receiver that answers 2xx, calls onFinding for
// each finding notice and onHeld for each held notice with its count so far,
// and keeps the held notices.
type heldPosts struct {
	mu   sync.Mutex
	held []string
	port string
}

func newHeldPosts(t *testing.T, onFinding func(), onHeld func(n int)) *heldPosts {
	t.Helper()
	h := &heldPosts{}
	rc := &receiver{answer: func(int, http.ResponseWriter) {}}
	h.port = serve(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rc.ServeHTTP(w, req)
		rc.mu.Lock()
		body := rc.bodies[len(rc.bodies)-1]
		rc.mu.Unlock()
		if !strings.Contains(body, `"source":"held"`) {
			if onFinding != nil {
				onFinding()
			}
			return
		}
		h.mu.Lock()
		h.held = append(h.held, body)
		n := len(h.held)
		h.mu.Unlock()
		if onHeld != nil {
			onHeld(n)
		}
	}))
	return h
}

func (h *heldPosts) posted() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.held...)
}

// options post r's findings and dir's held calls to h.
func (h *heldPosts) options(r rig, dir string) Options {
	o := r.webhookOptions(true, Webhook{URL: "http://127.0.0.1:" + h.port + "/"})
	o.HeldDir, o.Now = dir, func() time.Time { return heldAt.Add(5 * time.Minute) }
	return o
}

// wantStopped holds s to one Failure, ErrPlaneStopped naming dir.
func wantStopped(t *testing.T, s Summary, dir string) {
	t.Helper()
	if s.Failed != 1 || len(s.Failures) != 1 || s.Failures[0].Key != dir || !errors.Is(s.Failures[0].Err, ErrPlaneStopped) {
		t.Errorf("%+v; want one ErrPlaneStopped naming %s", s, dir)
	}
}

// TestAPlaneThatStopsDuringTheFindingsGetsNoHeldNotice: the plane runs when
// the listing is made and stops while the finding's notice is posted, so the
// pending call gets nothing and the run fails once, naming the directory.
func TestAPlaneThatStopsDuringTheFindingsGetsNoHeldNotice(t *testing.T) {
	asAnotherAccount(t)
	dir, p := heldPlane(t, "WAITING")
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	h := newHeldPosts(t, func() { mustDo(t, p.Close()) }, nil)
	s := r.run(t, h.options(r, dir))
	if got := h.posted(); len(got) != 0 || s.Delivered != 1 {
		t.Errorf("posted %q after the plane stopped, %+v; want the finding alone", got, s)
	}
	wantStopped(t, s, dir)
}

// TestAPlaneThatStopsWithNothingDueStillFails: the plane stops during the
// findings, and its directory holds no pending call; the run still fails,
// so a stopped plane exits 1 whatever it holds.
func TestAPlaneThatStopsWithNothingDueStillFails(t *testing.T) {
	asAnotherAccount(t)
	dir, p := heldPlane(t)
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	h := newHeldPosts(t, func() { mustDo(t, p.Close()) }, nil)
	s := r.run(t, h.options(r, dir))
	wantStopped(t, s, dir)
	if s.Delivered != 1 {
		t.Errorf("%+v; want the finding delivered", s)
	}
}

// TestAPlaneThatStopsBetweenHeldNoticesSendsNothingMore: the plane stops
// while the first held notice is posted; the second call gets nothing, and
// only the first is marked.
func TestAPlaneThatStopsBetweenHeldNoticesSendsNothingMore(t *testing.T) {
	asAnotherAccount(t)
	dir, p := heldPlane(t, "FIRST", "SECOND")
	r := newRig(t)
	h := newHeldPosts(t, nil, func(n int) {
		if n == 1 {
			mustDo(t, p.Close())
		}
	})
	s := r.run(t, h.options(r, dir))
	got := h.posted()
	if len(got) != 1 || s.Delivered != 1 {
		t.Fatalf("posted %q, %+v; want one held notice", got, s)
	}
	wantStopped(t, s, dir)
	n, err := ReadNotice([]byte(got[0]))
	mustDo(t, err)
	if want := `"` + HeldKey(n.ApprovalID) + `"` + "\n"; r.heldDelivered(t) != want {
		t.Errorf("the held list holds %q, want %q", r.heldDelivered(t), want)
	}
}

// TestACallListedWhileThePlaneWasStoppedIsNotAnnouncedOnceAnotherStarts:
// no plane holds the directory when it is listed, and a plane starts again
// during the findings; a stopped plane resumes none of its calls, so the
// pending call gets nothing.
func TestACallListedWhileThePlaneWasStoppedIsNotAnnouncedOnceAnotherStarts(t *testing.T) {
	asAnotherAccount(t)
	dir, p := heldPlane(t, "WAITING")
	mustDo(t, p.Close())
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	h := newHeldPosts(t, func() {
		q, err := approvals.OpenPlane(dir)
		mustDo(t, err)
		t.Cleanup(func() { mustDo(t, q.Close()) })
	}, nil)
	s := r.run(t, h.options(r, dir))
	if got := h.posted(); len(got) != 0 {
		t.Errorf("posted %q for a call listed while no plane held it", got)
	}
	wantStopped(t, s, dir)
}

// TestADirectorySwappedDuringTheRunAnnouncesNothing: while the finding is
// posted, the approvals directory is renamed away, its plane still holding
// it, and another store a plane holds stands at its name. The run cannot
// tell whether a plane holds the directory it listed, so it fails once,
// naming the directory, and announces nothing.
func TestADirectorySwappedDuringTheRunAnnouncesNothing(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	other := heldDir(t, "ELSEWHERE")
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	h := newHeldPosts(t, func() {
		mustDo(t, os.Rename(dir, dir+".moved"))
		mustDo(t, os.Rename(other, dir))
	}, nil)
	s := r.run(t, h.options(r, dir))
	if got := h.posted(); len(got) != 0 {
		t.Errorf("posted %q after the directory was swapped", got)
	}
	if len(s.Failures) != 1 || s.Failures[0].Key != dir || !errors.Is(s.Failures[0].Err, approvals.ErrDirectoryChanged) {
		t.Errorf("%+v; want one failure naming %s for a changed directory", s, dir)
	}
}

// TestAMarkThatDidNotReachTheDiskStopsTheHeldCalls: the finding's mark
// fails, so the run stops there; the pending call is not judged, nothing is
// handed for it, and the held list stays empty.
func TestAMarkThatDidNotReachTheDiskStopsTheHeldCalls(t *testing.T) {
	asAnotherAccount(t)
	dir := heldDir(t, "WAITING")
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	ops := fileOps{write: failingWrite(1), sync: osOps.sync, readLog: osOps.readLog}
	s, err := run(t.Context(), r.heldOptions(true, dir, heldAt.Add(time.Minute)), ops)
	wantIs(t, "a failed mark", err, ErrMark)
	if got := r.received(t); s.HeldRead || strings.Contains(got, "WAITING") || !strings.Contains(got, idA) {
		t.Errorf("%+v, handed %q; want the finding alone and the held calls not judged", s, got)
	}
	if b, err := os.ReadFile(filepath.Join(r.state, "held-delivered.jsonl")); err != nil || len(b) != 0 {
		t.Errorf("the held list holds %q, %v; want it empty", b, err)
	}
}

// TestARecordGoneBeforeItsNoticeIsCountedGone: the plane prunes the
// pending call while the finding is posted, so the read before its notice
// finds no record; nothing is posted and the call counts as gone, neither
// answered nor failed.
func TestARecordGoneBeforeItsNoticeIsCountedGone(t *testing.T) {
	asAnotherAccount(t)
	dir, p := heldPlane(t, "WAITING")
	t.Cleanup(func() { mustDo(t, p.Close()) })
	r := newRig(t)
	r.write(t, finding(idA, confirmed, alert))
	h := newHeldPosts(t, func() {
		n, err := p.Prune(t.Context(), heldExpires.Add(time.Second))
		if err != nil || n != 1 {
			t.Errorf("Prune = %d, %v; want the one call", n, err)
		}
	}, nil)
	s := r.run(t, h.options(r, dir))
	if got := h.posted(); len(got) != 0 {
		t.Errorf("posted %q for a call whose record is gone", got)
	}
	if s.Gone != 1 || s.Answered != 0 || s.Expired != 0 || s.Failed != 0 || s.Delivered != 1 {
		t.Errorf("%+v; want the finding delivered and one call gone", s)
	}
}
