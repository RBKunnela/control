//go:build unix

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reaction"
)

// codeStopStateUnavailable is the plane's code for a call it blocked because
// the stop state was unknown.
const codeStopStateUnavailable = "STOP_STATE_UNAVAILABLE"

// writeRetiredRoute writes in dir a v1alpha1 route of the listener's tenant
// under the fixture's rule, signed by the route key.
func writeRetiredRoute(t *testing.T, dir string) {
	t.Helper()
	doc, err := canon.Canonicalize(map[string]any{
		"kind": reaction.RetiredRouteKind, "route_id": fixtureRouteID, "serial": 1, "tenant_id": runsTenant, "scope": "run",
		"lift_public_key": base64.StdEncoding.EncodeToString(liftSigningKey().Public().(ed25519.PublicKey)),
		"rules": []any{map[string]any{"procedure_id": "refund", "version": "3", "digest": fixtureProcedure,
			"rule_id": fixtureRule, "rule_version": "1", "expires_seconds": 3600}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundle.SignBytesAs(reaction.RoutePayloadType, doc, routeSigningKey())
	if err != nil {
		t.Fatal(err)
	}
	writeEnvelope(t, dir, reaction.Envelope{PayloadType: reaction.RoutePayloadType, Payload: doc,
		Signatures: []reaction.Signature{{KeyID: policykey.KeyID(routeSigningKey().Public().(ed25519.PublicKey)), Signature: sig}}})
}

// TestAPlaneOverARetiredRouteBlocksEveryCall runs the built plane over a
// v1alpha1 route its route key signed: it starts, its stop state is unknown
// for another format version, and a run's call is refused
// STOP_STATE_UNAVAILABLE before it reaches the upstream. The same plane over
// the v1alpha4 route runs the call.
func TestAPlaneOverARetiredRouteBlocksEveryCall(t *testing.T) {
	t.Run("the control", func(t *testing.T) {
		rp := newRunsPlane(t, "stateless_http")
		rp.withRoute()
		sp := rp.start()
		agent := agentUnder(t, sp.listen, rp.open().token)
		expectRan(t, "a call over the v1alpha4 route", callTool(t, agent, toolReadTicket))
	})
	rp := newRunsPlane(t, "stateless_http")
	rp.withRoute()
	writeRetiredRoute(t, rp.dir)
	sp := rp.start()
	if s := stopsHealth(t, sp.health); s.State != "unknown" || s.Cause != string(reaction.CauseVersion) {
		t.Errorf("/healthz stops = %s, %q; want unknown, %q", s.State, s.Cause, reaction.CauseVersion)
	}
	agent := agentUnder(t, sp.listen, rp.open().token)
	res := callTool(t, agent, toolReadTicket)
	codes, _ := planeFields(res.Meta)["reason_codes"].([]any)
	if !res.IsError || !slices.Contains(codes, any(codeStopStateUnavailable)) {
		t.Fatalf("a call over a v1alpha1 route: isError %v, codes %v", res.IsError, codes)
	}
	if n := rp.up.count(toolReadTicket); n != 0 {
		t.Errorf("the blocked call reached the upstream %d times", n)
	}
}

// writeUnsignedRetiredRoute writes at path, for the signed authority, an
// envelope whose body is a v1alpha1 route naming dave's key and whose
// signature is no one's.
func writeUnsignedRetiredRoute(t *testing.T, path string) {
	t.Helper()
	keyID := policykey.KeyID(signedTestPublic("dave"))
	doc, err := canon.Canonicalize(map[string]any{
		"kind": reaction.RetiredRouteKind, "alg": "ed25519", "keyId": keyID, "route_id": fixtureRouteID, "serial": 1,
		"tenant_id": "acme", "scope": "run",
		"lift_public_key": base64.StdEncoding.EncodeToString(liftSigningKey().Public().(ed25519.PublicKey)),
		"rules": []any{map[string]any{"procedure_id": "refund", "version": "3", "digest": fixtureProcedure,
			"rule_id": fixtureRule, "rule_version": "1", "expires_seconds": 3600}},
	})
	noErr(t, err)
	raw, err := reaction.MarshalRouteFile(reaction.Envelope{PayloadType: reaction.SignedRoutePayloadType, Payload: doc,
		Signatures: []reaction.Signature{{KeyID: keyID, Signature: make([]byte, ed25519.SignatureSize)}}})
	noErr(t, err)
	writeTestFile(t, path, raw)
}

// TestASignedPlaneRefusesToStartOverAnUnsignedRetiredRoute: under the signed
// authority a route is no one's before it verifies, so a v1alpha1 body in an
// envelope no one signed is refused as any other kind is, the start refused
// and no floor raised, where the directory plane over a v1alpha1 route its
// route key signed starts with every call blocked
// (TestAPlaneOverARetiredRouteBlocksEveryCall). Doctor says the same.
func TestASignedPlaneRefusesToStartOverAnUnsignedRetiredRoute(t *testing.T) {
	tr := signedStopsTree(t)
	writeUnsignedRetiredRoute(t, filepath.Join(tr.dir, "route.json"))
	placedApart(t)
	doctorPlaneOwned = true
	status, out, _, line := doctorRun(t, tr, "fail    reaction ")
	doctorPlaneOwned = false
	if status != exitFail || !strings.Contains(line, reaction.ErrRouteKind.Error()) || !strings.HasSuffix(line, "; run refuses to start on it") {
		t.Errorf("signed doctor over an unsigned v1alpha1 route = %d, reaction line %q:\n%s", status, line, out)
	}

	p, err := buildOneAccount(t, tr)
	if p != nil || !errors.Is(err, reaction.ErrRouteKind) || errors.Is(err, reaction.ErrRouteRetired) {
		t.Errorf("a signed start over an unsigned v1alpha1 route = %v, %v; want the start refused with %q", p != nil, err, reaction.ErrRouteKind)
	}
	expectNoFloorRaised(t, tr, "a signed start over an unsigned v1alpha1 route")
}

// TestDoctorSaysAPlaneOverARetiredRouteStartsBlocked: doctor fails a
// v1alpha1 route its route key signed and says what run does on it: it
// starts with every call blocked.
func TestDoctorSaysAPlaneOverARetiredRouteStartsBlocked(t *testing.T) {
	tr := newTree(t)
	tr.withReaction(t)
	writeRetiredRoute(t, tr.dir)
	line := doctorLine(t, tr, "fail    reaction ")
	want := "reaction.route: " + reaction.ErrRouteRetired.Error() + "; run starts on it with every call blocked"
	if !strings.HasSuffix(line, want) {
		t.Errorf("the reaction line is %q, want it to end %q", line, want)
	}
}
