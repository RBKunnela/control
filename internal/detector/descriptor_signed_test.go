package detector_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/trust"
)

// rosterOf is a roster port over a roster the key "root" signed in which
// alice operates t1/A and carol and dave administer t1/A.
func rosterOf(t *testing.T) trust.Roster {
	t.Helper()
	return signedRoster(t, "roster-a", 1, rosterEntry("alice", "alice", "operate"), rosterEntry("carol", "carol", "admin"),
		rosterEntry("dave", "dave", "admin"))
}

// rosterEntry is the operator entry of the key called key, for subject,
// with one grant over t1/A at level.
func rosterEntry(key, subject, level string) map[string]any {
	return map[string]any{"keyId": idOf(key), "alg": "ed25519", "role": "operator", "subject": subject,
		"publicKey": formatPublic(key), "grants": []any{map[string]any{"tenant": "t1", "project": "A", "level": level}}}
}

// signedRoster is a roster port, with a floor of its own, over the roster
// id at serial that the key "root" signed, naming keys.
func signedRoster(t *testing.T, id string, serial int64, keys ...any) trust.Roster {
	t.Helper()
	body, err := canon.Canonicalize(map[string]any{
		"kind": trust.DocumentKind, "rosterId": id, "serial": serial,
		"issuedAt": "2026-12-14T12:00:00Z", "expiresAt": "2026-12-15T12:00:00Z", "keys": keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, floor := filepath.Join(dir, "roster.json"), filepath.Join(dir, "floor")
	if err := os.WriteFile(path, envelope(t, trust.PayloadType, body, "root", idOf("root")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := policystate.InitAuthority(t.Context(), floor, id); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(t.Context(), trust.Config{Root: public("root"), RosterID: id, Path: path, FloorDir: floor,
		Clock: func() time.Time { return midway }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// operatorSigned is the descriptor members signed by the operator signer,
// naming its key, as an envelope and its parts.
func operatorSigned(t *testing.T, signer string, members map[string]any) ([]byte, operators.Envelope) {
	t.Helper()
	body := canonicalBody(t, with(members, map[string]any{"alg": "ed25519", "keyId": idOf(signer)}))
	raw := envelope(t, detector.DescriptorPayloadType, body, signer, idOf(signer))
	env, err := parseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, env
}

// operatorTrust authenticates env for act, authorizes that answer for act
// over t1/A, and asks r about the detector key env's body names.
func operatorTrust(t *testing.T, r trust.Roster, act operators.Act, env operators.Envelope) detector.Trust {
	t.Helper()
	authn, err := operators.NewAuthenticator("", r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	authz, err := operators.NewAuthorizer("", r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	who := authn.Authenticate(t.Context(), act, env)
	return detector.Trust{Operator: who, Permission: authz.Authorize(t.Context(), who, operators.Request{Act: act, Tenant: "t1", Project: "A"}),
		DetectorKey: detectorKeyOf(t, r, env.Payload)}
}

// detectorKeyOf is r's answer on the detector key body names, and the zero
// answer for a body that is no descriptor.
func detectorKeyOf(t *testing.T, r trust.Roster, body []byte) operators.KeyLookup {
	t.Helper()
	d, err := detector.ReadDescriptor(body)
	if err != nil {
		return operators.KeyLookup{}
	}
	l, err := operators.NewLookup(r, operators.Bounds{})
	if err != nil {
		t.Fatal(err)
	}
	return l.LookupKey(t.Context(), d.PublicKey())
}

func TestAnAdministratorsDescriptorIsAdmittedOnASignedLayout(t *testing.T) {
	r := rosterOf(t)
	raw, env := operatorSigned(t, "carol", descriptorBody())
	a := detector.Verify(raw, operatorTrust(t, r, operators.ActDetector, env), reader())
	if a.State() != detector.StateAdmitted || a.Descriptor().DetectorID() != "acme-scan" {
		t.Fatalf("carol's descriptor: %s", a.State())
	}
}

// TestASignedLayoutRefusesWhatTheOperatorPortsDoNotVouchFor: an operator
// without the admin level, an authentication of another body or another
// act, a grant over another project, a body without the signer members, a
// detector key that is the operator's own, and an answer that is not one.
func TestASignedLayoutRefusesWhatTheOperatorPortsDoNotVouchFor(t *testing.T) {
	r := rosterOf(t)
	raw, env := operatorSigned(t, "carol", descriptorBody())
	_, other := operatorSigned(t, "carol", with(descriptorBody(), map[string]any{"serial": int64(4)}))
	rawB, envB := operatorSigned(t, "carol", with(descriptorBody(), map[string]any{"project_id": "B"}))
	rawAlice, envAlice := operatorSigned(t, "alice", descriptorBody())
	rawOwn, envOwn := operatorSigned(t, "carol", with(descriptorBody(), map[string]any{"public_key": formatPublic("carol")}))
	unsignedBody := canonicalBody(t, descriptorBody())
	rawPlain := envelope(t, detector.DescriptorPayloadType, unsignedBody, "carol", idOf("carol"))
	envPlain, err := parseEnvelope(rawPlain)
	if err != nil {
		t.Fatal(err)
	}
	asApproval := env
	asApproval.PayloadType = operators.AnswerPayloadType
	sameBodyApproved := env
	sameBodyApproved.PayloadType = operators.AnswerPayloadType
	sameBodyApproved = signedBy(t, sameBodyApproved, "carol")
	carolApprovesTheBody := operatorTrust(t, r, operators.ActApprove, sameBodyApproved)
	if carolApprovesTheBody.Operator.State() != operators.AuthAuthenticated {
		t.Fatalf("the body signed as an approval was not authenticated: %q", carolApprovesTheBody.Operator.Cause())
	}
	carolForB := operatorTrust(t, r, operators.ActDetector, env)
	carolForB.Operator = operatorTrust(t, r, operators.ActDetector, envB).Operator
	aliceApproves := operatorTrust(t, r, operators.ActApprove, answerOf(t, "alice"))
	carolWithAlicesGrant := operatorTrust(t, r, operators.ActDetector, env)
	carolWithAlicesGrant.Permission = aliceApproves.Permission
	cases := []struct {
		name  string
		raw   []byte
		trust detector.Trust
		want  detector.State
	}{
		{"an operator, not an administrator", rawAlice, operatorTrust(t, r, operators.ActDetector, envAlice), detector.StateNotPermitted},
		{"an operate grant for another act", raw, carolWithAlicesGrant, detector.StateNotPermitted},
		{"the authentication of another body", raw, operatorTrust(t, r, operators.ActDetector, other), detector.StateBadSignature},
		{"a descriptor authenticated as an approval", raw, operatorTrust(t, r, operators.ActApprove, asApproval), detector.StateBadSignature},
		{"the same body authenticated as an approval", raw, carolApprovesTheBody, detector.StateBadSignature},
		{"a grant over A for a descriptor of B", rawB, carolForB, detector.StateNotPermitted},
		{"a body without the signer members", rawPlain, operatorTrust(t, r, operators.ActDetector, envPlain), detector.StateBadSignature},
		{"the operator's key as the detector's", rawOwn, operatorTrust(t, r, operators.ActDetector, envOwn), detector.StateMalformed},
		{"no answer", raw, detector.Trust{Operator: operators.Authentication{}}, detector.StateUnknown},
		{"an unknown signer", raw, operatorTrust(t, r, operators.ActDetector, signedBy(t, env, "mallory")), detector.StateUnknownKey},
		{"both a route key and an operator", raw, withRouteKey(operatorTrust(t, r, operators.ActDetector, env)), detector.StateUnknown},
	}
	for _, c := range cases {
		if a := detector.Verify(c.raw, c.trust, reader()); a.State() != c.want {
			t.Errorf("%s: %s, want %s", c.name, a.State(), c.want)
		}
	}
}

// TestAPermissionIsTheAuthenticatedOperatorsForTheDetectorAct: a
// permission granted to another operator's key, in either direction and
// between two administrators, or for another act at the admin level, does
// not stand beside an authentication; each operator's own pair is admitted.
func TestAPermissionIsTheAuthenticatedOperatorsForTheDetectorAct(t *testing.T) {
	r := rosterOf(t)
	rawAlice, envAlice := operatorSigned(t, "alice", descriptorBody())
	rawCarol, envCarol := operatorSigned(t, "carol", descriptorBody())
	rawDave, envDave := operatorSigned(t, "dave", descriptorBody())
	alice := operatorTrust(t, r, operators.ActDetector, envAlice)
	carol := operatorTrust(t, r, operators.ActDetector, envCarol)
	dave := operatorTrust(t, r, operators.ActDetector, envDave)
	carolRoutes := operatorTrust(t, r, operators.ActRoute, statementOf(t, "carol", operators.RoutePayloadType))
	for name, p := range map[string]operators.Permission{"carol's": carol.Permission, "dave's": dave.Permission, "carol's route": carolRoutes.Permission} {
		if p.State() != operators.PermPermitted || p.Grant().Level != trust.LevelAdmin {
			t.Fatalf("%s permission is not an admin's: %d %q", name, p.State(), p.Cause())
		}
	}
	mix := func(who, perm detector.Trust) detector.Trust {
		return detector.Trust{Operator: who.Operator, Permission: perm.Permission, DetectorKey: who.DetectorKey}
	}
	cases := []struct {
		name  string
		raw   []byte
		trust detector.Trust
		want  detector.State
	}{
		{"alice's authentication, carol's permission", rawAlice, mix(alice, carol), detector.StateNotPermitted},
		{"carol's authentication, alice's permission", rawCarol, mix(carol, alice), detector.StateNotPermitted},
		{"carol's authentication, dave's permission", rawCarol, mix(carol, dave), detector.StateNotPermitted},
		{"dave's authentication, carol's permission", rawDave, mix(dave, carol), detector.StateNotPermitted},
		{"carol's permission for the route act", rawCarol, mix(carol, carolRoutes), detector.StateNotPermitted},
		{"carol's own", rawCarol, carol, detector.StateAdmitted},
		{"dave's own", rawDave, dave, detector.StateAdmitted},
	}
	for _, c := range cases {
		if a := detector.Verify(c.raw, c.trust, reader()); a.State() != c.want {
			t.Errorf("%s: %s, want %s", c.name, a.State(), c.want)
		}
	}
}

// TestTheEnvelopeAnOperatorSignedVerifiesUnderTheirKey: beside a valid
// authentication of the same body, an envelope whose own signature is zero,
// or another key's under the operator's id, is refused, so the bytes kept
// verify by themselves.
func TestTheEnvelopeAnOperatorSignedVerifiesUnderTheirKey(t *testing.T) {
	r := rosterOf(t)
	raw, env := operatorSigned(t, "carol", descriptorBody())
	tr := operatorTrust(t, r, operators.ActDetector, env)
	if a := detector.Verify(raw, tr, reader()); a.State() != detector.StateAdmitted {
		t.Fatalf("carol's envelope: %s", a.State())
	}
	zero := marshal(t, policy.StatementEnvelope{PayloadType: detector.DescriptorPayloadType, Payload: env.Payload,
		Signatures: []policy.StatementSignature{{KeyID: idOf("carol"), Signature: make([]byte, 64)}}})
	for name, bogus := range map[string][]byte{
		"a zero signature":               zero,
		"dave's signature under carol's": envelope(t, detector.DescriptorPayloadType, env.Payload, "dave", idOf("carol")),
	} {
		if a := detector.Verify(bogus, tr, reader()); a.State() != detector.StateBadSignature {
			t.Errorf("%s with carol's authentication: %s, want bad signature", name, a.State())
		}
	}
}

// statementOf is a statement of payloadType signed by signer, naming its key.
func statementOf(t *testing.T, signer, payloadType string) operators.Envelope {
	t.Helper()
	body := canonicalBody(t, map[string]any{"alg": "ed25519", "keyId": idOf(signer), "kind": "statement"})
	env, err := parseEnvelope(envelope(t, payloadType, body, signer, idOf(signer)))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func withRouteKey(tr detector.Trust) detector.Trust {
	tr.RouteKey = public("route")
	return tr
}

// signedBy is env's body signed again by signer.
func signedBy(t *testing.T, env operators.Envelope, signer string) operators.Envelope {
	t.Helper()
	out, err := parseEnvelope(envelope(t, env.PayloadType, env.Payload, signer, idOf(signer)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// answerOf is an approval answer signed by signer.
func answerOf(t *testing.T, signer string) operators.Envelope {
	t.Helper()
	body := canonicalBody(t, map[string]any{"alg": "ed25519", "keyId": idOf(signer), "decision": "approve"})
	env, err := parseEnvelope(envelope(t, operators.AnswerPayloadType, body, signer, idOf(signer)))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func parseEnvelope(raw []byte) (policy.StatementEnvelope, error) {
	return policykey.ParseEnvelope(raw, 1<<22)
}

func formatPublic(name string) string { return policykey.FormatPublic(public(name)) }
