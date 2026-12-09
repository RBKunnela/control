//go:build twoaccounts && unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNotifyReadsHeldCallsOnlyFromAnAccountThatCannotApprove: the approvals
// directory is the plane's, 2750 in the operator's group, holding a call
// the running plane held under the signed authority. notify --held run as
// the operator, who may read it and write nothing in it, hands the program
// the alert's notice and the held call's; run as the plane's account, which
// may write it, it is refused naming the directory and hands nothing. A
// record the operator cannot decode is then a failure, exit 1, and so is a
// directory no plane holds any more.
func TestNotifyReadsHeldCallsOnlyFromAnAccountThatCannotApprove(t *testing.T) {
	plane, operator := twoAccounts(t)
	dir, p := signedStore(t)
	hold(t, p, waitingID, clockNow().Add(time.Hour))
	giveTree(t, dir, account{uid: plane.uid, gid: operator.gid})
	openToEveryAccount(t, filepath.Dir(dir))
	if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rigOf := func(a account) notifyRig {
		r := newNotifyRig(t)
		for _, d := range []string{r.findings, r.state, r.record} {
			giveTree(t, d, a)
			openToEveryAccount(t, filepath.Dir(d))
		}
		return r
	}
	args := func(r notifyRig, init bool) []string {
		out := []string{"notify", "--findings", r.findings, "--state", r.state, "--format", "notice", "--held", dir}
		if init {
			out = append(out, "--init")
		}
		return append(out, "--", self, notifyHelperArg, "ok", r.record)
	}

	asPlane := rigOf(plane)
	stdout, stderr, code := plane.as(t, "cli", args(asPlane, true))
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "this account may write the approvals directory: "+dir) {
		t.Errorf("--held as the plane's account answered %d: %q %q; want it refused naming %s", code, stdout, stderr, dir)
	}
	if got := asPlane.received(t); got != "" {
		t.Errorf("the refused run handed %q", got)
	}

	asOperator := rigOf(operator)
	stdout, stderr, code = operator.as(t, "cli", args(asOperator, true))
	if code != exitOK || !strings.Contains(stdout, "2 delivered") || !strings.Contains(stdout, "held: 0 answered, 0 expired") {
		t.Errorf("--held as the operator answered %d: %q %q; want both notices delivered", code, stdout, stderr)
	}
	received := asOperator.received(t)
	if !strings.HasPrefix(received, ntNotice) || !strings.Contains(received, `"source":"held"`) ||
		!strings.Contains(received, `"approval_id":"`+waitingID+`"`) {
		t.Errorf("the operator's program was handed %q", received)
	}

	broken := filepath.Join(dir, "BROKEN.0-held.rec")
	if err := os.WriteFile(broken, []byte("not a record"), 0o640); err != nil {
		t.Fatal(err)
	}
	giveTree(t, dir, account{uid: plane.uid, gid: operator.gid})
	stdout, stderr, code = operator.as(t, "cli", args(asOperator, false))
	if code != exitFail || !strings.Contains(stdout, "failed BROKEN.0-held.rec") {
		t.Errorf("an unreadable record answered %d: %q %q; want exit 1 naming it", code, stdout, stderr)
	}

	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for run := range 2 {
		stdout, stderr, code = operator.as(t, "cli", args(asOperator, false))
		if code != exitFail || !strings.Contains(stdout, "failed "+dir+": notify: no plane holds the approvals directory") {
			t.Errorf("run %d over a stopped plane answered %d: %q %q; want exit 1 naming the directory", run+1, code, stdout, stderr)
		}
	}
}
