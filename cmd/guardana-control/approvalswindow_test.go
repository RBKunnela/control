package main

import (
	"context"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/approvals"
)

// TestAnApprovalThePlaneCannotCountIsPassedOver: this key's own approval of
// this hold at the approval's name, dated before the request or after the
// command's clock, is no approval the plane counts by now, so approve passes
// it over and files a fresh one under the next label. Dated within that
// window it is the answer filed earlier, and approve refuses.
func TestAnApprovalThePlaneCannotCountIsPassedOver(t *testing.T) {
	for name, c := range map[string]struct {
		date  func(decided, requested time.Time) time.Time
		filed bool
	}{
		"dated before the request":  {func(_, requested time.Time) time.Time { return requested.Add(-time.Nanosecond) }, true},
		"dated after the clock":     {func(decided, _ time.Time) time.Time { return decided.Add(time.Hour) }, true},
		"dated within the window":   {func(decided, _ time.Time) time.Time { return decided }, false},
		"dated at the request time": {func(_, requested time.Time) time.Time { return requested }, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSquatSetup(t)
			first := waitingID + "." + keyLabel(s.pub) + "-approve.answer"
			_, env := answeredElsewhere(t, "approve", s.dir, s.keyFile, waitingID)
			writeEnvelope(t, filepath.Join(s.box, first), resigned(t, env, s.keyFile, func(a *approvals.Answer) {
				a.DecidedAt = c.date(a.DecidedAt, requestedAt(t, s.dir))
			}))
			before := files(t, s.box)
			code, stdout, stderr := invoke(t, "approvals", "approve", "--key", s.keyFile, "--inbox", s.box, s.dir, waitingID)
			if !c.filed {
				if code != exitFail || stdout != "" || !strings.Contains(stderr, "this account's own") {
					t.Errorf("exit %d, stdout %q, stderr %q; want refused as this account's own answer", code, stdout, stderr)
				}
				if after := files(t, s.box); !maps.Equal(before, after) {
					t.Errorf("the inbox went from %v to %v; want nothing filed", before, after)
				}
				return
			}
			fresh := waitingID + "." + keyLabel(s.pub) + "-approve-2.answer"
			if code != exitOK || !strings.Contains(stderr, first+" is held by a file that is not this answer") || !strings.Contains(stdout, filepath.Join(s.box, fresh)) {
				t.Errorf("exit %d, stdout %q, stderr %q; want the approval filed as %s", code, stdout, stderr, fresh)
			}
		})
	}
}

// requestedAt is when the plane in dir held waitingID.
func requestedAt(t *testing.T, dir string) time.Time {
	t.Helper()
	r, err := approvals.OpenReader(dir)
	failOn(t, err)
	defer func() { _ = r.Close() }()
	rec, err := r.Held(context.Background(), waitingID)
	failOn(t, err)
	return rec.Approval.GetRequestedAt().AsTime()
}

// TestARejectionDatedBeforeTheRequestIsStillFiledEarlier: the plane counts a
// rejection however it is dated, so this key's rejection of this hold dated
// before the request is the answer filed earlier, and reject refuses.
func TestARejectionDatedBeforeTheRequestIsStillFiledEarlier(t *testing.T) {
	s := newSquatSetup(t)
	_, env := rejectedElsewhere(t, s.dir, s.keyFile, waitingID)
	writeEnvelope(t, filepath.Join(s.box, s.first), resigned(t, env, s.keyFile, func(a *approvals.Answer) {
		a.DecidedAt = a.DecidedAt.Add(-time.Hour)
	}))
	code, stdout, stderr := invoke(t, "approvals", "reject", "--key", s.keyFile, "--inbox", s.box, s.dir, waitingID)
	if code != exitFail || stdout != "" || !strings.Contains(stderr, "this account's own") {
		t.Errorf("exit %d, stdout %q, stderr %q; want refused as this account's own answer", code, stdout, stderr)
	}
}
