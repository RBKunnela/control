package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/reaction/stoplist"
	"github.com/guardana/control/internal/reaction/stopwrite"
)

// agentRouteDoc is stopRouteDoc whose REPEATED_DENIAL stops the agent for
// ten minutes. LIFTKEY is filled in.
const agentRouteDoc = `{"kind":"reaction-route/v1alpha4","route_id":"refund-stops","serial":2,` +
	`"tenant_id":"acme","project_id":"orders","lift_public_key":"LIFTKEY","rules":[` +
	`{"procedure_id":"refund","version":"1","digest":"` + stopProcDigest + `",` +
	`"rule_id":"REPEATED_DENIAL","rule_version":"2","scope":"agent","expires_seconds":600},` +
	`{"procedure_id":"refund","version":"1","digest":"` + stopProcDigest + `",` +
	`"rule_id":"STEP_OUTSIDE_PROCEDURE","rule_version":"1","scope":"run"}]}`

// withAgentRoute signs agentRouteDoc under the route key over the tree's
// route and starts the tree's list under it.
func (tr *stopTree) withAgentRoute(t *testing.T) {
	t.Helper()
	lift := base64.StdEncoding.EncodeToString(seeded(0x4c).Public().(ed25519.PublicKey))
	tr.parsed = signRouteFile(t, tr.route, strings.Replace(agentRouteDoc, "LIFTKEY", lift, 1), seeded(0x52))
	if err := os.Remove(filepath.Join(tr.stops, stoplist.FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := stopwrite.Init(context.Background(), tr.stops, tr.parsed, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// TestAV1Alpha4RouteStopsAnAgentAndItsLiftKeyLiftsIt: react writes a 4.0
// stop of the agent of a denied run, a later finding of another run of the
// same agent is covered by it, and stops lift --agent with the route's lift
// key writes a 4.0 lift of a reaction-route/v1alpha4 lift that ends it. The
// route key is refused as the lift's signer and writes nothing; --principal
// is taken under a v1alpha4 route and refused only for naming no stop.
func TestAV1Alpha4RouteStopsAnAgentAndItsLiftKeyLiftsIt(t *testing.T) {
	tr := newStopTree(t)
	tr.withAgentRoute(t)
	now := time.Now()
	code, stdout, stderr := tr.react(t, tr.findingsDir(t, "log",
		finding(1, tr.open, denial, confirmed), finding(2, tr.second, denial, confirmed)), now)
	reacted(t, code, stdout, stderr,
		"stop line 2 agent planner run "+tr.open+" finding "+fid(1)+" rule REPEATED_DENIAL expires_at "+lineTime(now.Add(600*time.Second)),
		"covered line 3 agent planner run "+tr.second+" finding "+fid(2),
		"stops 1, covered 1, already named 0, not stopping 0, not written 0")
	expectLinesHold(t, tr, []int{2, 3}, `"version":"4.0"`, `"project_id":"orders"`, `"scope":"agent"`, `"subject":"planner"`)
	expectLiftsRefused(t, tr)

	code, stdout, stderr = invoke(t, withFlags(tr.routeArgs(), "stops", "lift", "--key", tr.liftKey, "--agent", "planner", tr.stops)...)
	if code != exitOK || stdout != "lift line 4 agent planner through line 3\n" {
		t.Fatalf("stops lift --agent: %d, %q %q", code, stdout, stderr)
	}
	expectLinesHold(t, tr, []int{4}, `"kind":"lift"`, `"version":"4.0"`, `"scope":"agent"`, `"subject":"planner"`, `"through_line":3`)
	if left := tr.judged(t, now).Entries(); len(left) != 0 {
		t.Errorf("stops after the lift: %+v", left)
	}
}

// expectLinesHold fails unless each of the list's lines numbered at holds
// each of wants.
func expectLinesHold(t *testing.T, tr stopTree, at []int, wants ...string) {
	t.Helper()
	lines := strings.Split(string(tr.listBytes(t)), "\n")
	for _, n := range at {
		for _, want := range wants {
			if !strings.Contains(lines[n-1], want) {
				t.Errorf("line %d of the list holds no %s: %s", n, want, lines[n-1])
			}
		}
	}
}

// expectLiftsRefused fails unless a lift of planner signed by the route key,
// and a lift of a principal with no stop, are refused and write nothing.
func expectLiftsRefused(t *testing.T, tr stopTree) {
	t.Helper()
	before := tr.listBytes(t)
	byRouteKey := withFlags(tr.routeArgs(), "stops", "lift", "--key", tr.routeKey, "--agent", "planner", tr.stops)
	if code, _, stderr := invoke(t, byRouteKey...); code != exitFail || !strings.Contains(stderr, "lift_public_key") {
		t.Errorf("stops lift signed by the route key: %d, %q", code, stderr)
	}
	if code, _, stderr := invoke(t, withFlags(tr.routeArgs(), "stops", "lift", "--key", tr.liftKey, "--principal", "alice", tr.stops)...); code != exitFail ||
		!strings.Contains(stderr, "principal alice has no stop") {
		t.Errorf("stops lift --principal of no stop: %d, %q", code, stderr)
	}
	if !bytes.Equal(tr.listBytes(t), before) {
		t.Fatal("a refused lift changed the list")
	}
}

// TestRouteSignRefusesAV1Alpha1Route: route sign refuses a v1alpha1 route
// document, naming route sign and stops init, and writes nothing; the same
// rules as a v1alpha4 document are signed.
func TestRouteSignRefusesAV1Alpha1Route(t *testing.T) {
	tr := newStopTree(t)
	retired := strings.NewReplacer(`"kind":"reaction-route/v1alpha4"`, `"kind":"reaction-route/v1alpha1"`,
		`"project_id":"orders"`, `"scope":"run"`, `,"scope":"run"`, ``).Replace(routeDoc(seeded(0x4c), 3))
	if strings.Contains(retired, "v1alpha4") || strings.Contains(retired, "project_id") {
		t.Fatalf("the v1alpha1 document still names v1alpha4 or a project: %s", retired)
	}
	for _, c := range []struct {
		name, doc string
		ok        bool
	}{{"v1alpha4", routeDoc(seeded(0x4c), 3), true}, {"v1alpha1", retired, false}} {
		doc, out := filepath.Join(tr.dir, c.name+".json"), filepath.Join(tr.dir, c.name+".signed")
		writeFixture(t, doc, c.doc)
		code, _, stderr := invoke(t, signArgs(tr.routeKey, out, doc)...)
		_, statErr := os.Stat(out)
		if c.ok {
			if code != exitOK || statErr != nil {
				t.Errorf("route sign of the %s document: %d, %q, %v", c.name, code, stderr, statErr)
			}
			continue
		}
		if code != exitFail || !strings.Contains(stderr, "route sign") || !strings.Contains(stderr, "stops init") ||
			!strings.Contains(stderr, reaction.RetiredRouteKind) || !os.IsNotExist(statErr) {
			t.Errorf("route sign of the %s document: %d, %q, wrote %v", c.name, code, stderr, statErr == nil)
		}
	}
}
