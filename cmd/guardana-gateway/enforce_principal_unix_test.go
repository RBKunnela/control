//go:build unix

package main

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/guardana/control/adapters/enforce"
	enforcev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/enforce/v1alpha1"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
)

// admitReadOrder admits read_order through the enforcement API plane p's
// adapter under token and decodes the answer.
func admitReadOrder(t *testing.T, p *plane, token string) *enforcev1alpha1.AdmitResponse {
	t.Helper()
	status, body := operate(t, p, token, enforce.PathAdmit, admitBody(enforceRead, `{"id":"ord-1"}`, 0))
	resp := &enforcev1alpha1.AdmitResponse{}
	if status != http.StatusOK || protojson.Unmarshal([]byte(body), resp) != nil {
		t.Fatalf("admit read_order: %d %s", status, body)
	}
	return resp
}

// TestAnEnforcementAPICallReadsAnyActivePrincipalStopAsUnknown: the
// enforcement API authenticates no caller, so its call carries no principal
// for a stop: an active principal stop of the plane's tenant, of another
// principal or of listener.principal.id, blocks the call INDETERMINATE with
// STOP_STATE_UNAVAILABLE, the health answer holds the stop and doctor says
// every call reads it as unknown. With no stop the same call runs.
func TestAnEnforcementAPICallReadsAnyActivePrincipalStopAsUnknown(t *testing.T) {
	for _, c := range []struct {
		name, stopped string
		outcome       enforcev1alpha1.Outcome
		verdict       controlv1.Verdict
		codes         []string
	}{
		{"no stop", "", enforcev1alpha1.Outcome_OUTCOME_EXECUTE, controlv1.Verdict_VERDICT_ALLOW, []string{"RULE_ALLOW"}},
		{"a stop of another principal", "alice", enforcev1alpha1.Outcome_OUTCOME_BLOCK, controlv1.Verdict_VERDICT_INDETERMINATE,
			[]string{codeStopStateUnavailable}},
		{"a stop of the configured principal", runsPrincipal, enforcev1alpha1.Outcome_OUTCOME_BLOCK, controlv1.Verdict_VERDICT_INDETERMINATE,
			[]string{codeStopStateUnavailable}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := newEnforceTree(t, "30s", "unix://"+exportSocket(t))
			if c.stopped != "" {
				writePrincipalStop(t, tr.dir, c.stopped)
				var stdout, stderr bytes.Buffer
				_ = doctor(context.Background(), tr.config, &stdout, &stderr)
				want := "       stop of principal " + c.stopped + ": every call of this plane reads it as unknown and is blocked, " +
					"since the enforcement API authenticates no caller, so no call carries a principal\n"
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("doctor does not say %q:\n%s", want, stdout.String())
				}
			}
			p := servedEnforcer(t, tr)
			resp := admitReadOrder(t, p, tr.openRun(t))
			if resp.GetOutcome() != c.outcome || resp.GetDecision().GetVerdict() != c.verdict ||
				!slices.Equal(resp.GetDecision().GetReasonCodes(), c.codes) {
				t.Errorf("read_order: %v, %v %v; want %v, %v %v", resp.GetOutcome(), resp.GetDecision().GetVerdict(),
					resp.GetDecision().GetReasonCodes(), c.outcome, c.verdict, c.codes)
			}
			if c.stopped == "" {
				return
			}
			_, body := p.healthAt(time.Now())
			stops, _ := body["stops"].(map[string]any)
			if unheld, _ := stops["unheld_entries"].([]any); len(unheld) != 0 || stops["active"] != float64(1) {
				t.Errorf("the health answer holds %v active, %v unheld; want 1 and none", stops["active"], stops["unheld_entries"])
			}
		})
	}
}

// TestAPrincipalPauseOfAnyoneCoversEveryEnforcementAPICall: no enforcement
// API call carries a principal, so a pause of any principal pauses the call,
// doctor and the health answer say the entry covers all and why; under a
// clear pause file the same call runs.
func TestAPrincipalPauseOfAnyoneCoversEveryEnforcementAPICall(t *testing.T) {
	tr := newEnforceTree(t, "30s", "unix://"+exportSocket(t))
	dir := filepath.Join(tr.dir, "pause")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pause.json")
	byAlice := pauseDocument(pauseEntry("p-alice", `{"kind":"principal","id":"alice"}`))
	writePauseFile(t, path, byAlice)
	setEnv(t, "pause.file", "pause/pause.json")
	setEnv(t, "pause.poll_interval", "1s")
	why := "the enforcement API authenticates no caller, so no call carries a principal"
	var stdout, stderr bytes.Buffer
	if status := doctor(context.Background(), tr.config, &stdout, &stderr); status != exitOK {
		t.Errorf("doctor exited %d", status)
	}
	out := stdout.String()
	for _, want := range []string{
		"1 covering all of this plane's calls, 0 some, 0 none",
		`       pause entry p-alice names principal "alice", and it pauses every call this plane runs: ` + why + "\n",
		"none: the enforcement API authenticates no caller, so a principal stop or pause covers every call",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor does not say %q:\n%s", want, out)
		}
	}

	writePauseFile(t, path, pauseClear)
	p := servedEnforcer(t, tr)
	token := tr.openRun(t)
	if resp := admitReadOrder(t, p, token); resp.GetOutcome() != enforcev1alpha1.Outcome_OUTCOME_EXECUTE {
		t.Fatalf("read_order under a clear pause file: %v %v", resp.GetOutcome(), resp.GetDecision().GetReasonCodes())
	}
	writePauseFile(t, path, byAlice)
	p.poller.Poll()
	if resp := admitReadOrder(t, p, token); resp.GetOutcome() != enforcev1alpha1.Outcome_OUTCOME_BLOCK ||
		!slices.Equal(resp.GetDecision().GetReasonCodes(), []string{"PAUSED"}) {
		t.Errorf("read_order under a pause of alice: %v %v", resp.GetOutcome(), resp.GetDecision().GetReasonCodes())
	}
	if covers, causes := coverageOf(t, p); !maps.Equal(covers, map[string]any{"p-alice": "all"}) ||
		!maps.Equal(causes, map[string]any{"p-alice": why}) {
		t.Errorf("a pause of alice covers %v with causes %v, want all and why", covers, causes)
	}
}
