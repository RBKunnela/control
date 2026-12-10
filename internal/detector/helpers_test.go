package detector_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"maps"
	"testing"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
)

func private(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("detector-test/" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func public(name string) ed25519.PublicKey { return private(name).Public().(ed25519.PublicKey) }

const packDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

var (
	notBefore = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	expiresAt = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	midway    = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
)

// descriptorBody is the members of a descriptor admitting acme-scan, whose
// key is "acme", to t1/A, heuristic at most, at serial 3, for December.
func descriptorBody() map[string]any {
	return map[string]any{
		"kind": detector.DescriptorKind, "detector_id": "acme-scan",
		"public_key": policykey.FormatPublic(public("acme")), "highest_source": "FINDING_SOURCE_HEURISTIC",
		"rule_pack": map[string]any{"pack_id": "acme-rules", "version": "7", "digest": packDigest},
		"tenant_id": "t1", "project_id": "A", "serial": int64(3),
		"not_before": notBefore.Format(time.RFC3339), "expires_at": expiresAt.Format(time.RFC3339),
	}
}

// with is members with each of changes set, or removed where its value is
// nil.
func with(members map[string]any, changes map[string]any) map[string]any {
	out := maps.Clone(members)
	for k, v := range changes {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

func canonicalBody(t *testing.T, members map[string]any) []byte {
	t.Helper()
	body, err := canon.Canonicalize(members)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// envelope signs body under payloadType with the key called signer, naming
// keyid as its key id, and writes the envelope.
func envelope(t *testing.T, payloadType string, body []byte, signer, keyid string) []byte {
	t.Helper()
	sig, err := bundle.SignBytesAs(payloadType, body, private(signer))
	if err != nil {
		t.Fatal(err)
	}
	return marshal(t, policy.StatementEnvelope{PayloadType: payloadType, Payload: body,
		Signatures: []policy.StatementSignature{{KeyID: keyid, Signature: sig}}})
}

func marshal(t *testing.T, env policy.StatementEnvelope) []byte {
	t.Helper()
	raw, err := policykey.MarshalEnvelope(env, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func idOf(name string) string { return policykey.KeyID(public(name)) }

// routeSigned is members signed with the route key, "route".
func routeSigned(t *testing.T, members map[string]any) []byte {
	t.Helper()
	return envelope(t, detector.DescriptorPayloadType, canonicalBody(t, members), "route", idOf("route"))
}

func routeTrust() detector.Trust { return detector.Trust{RouteKey: public("route")} }

func reader() detector.Reader { return detector.Reader{Tenant: "t1", Project: "A", Now: midway} }

// admitted is the standard descriptor admitted under the route key.
func admitted(t *testing.T) detector.Admission {
	t.Helper()
	a := detector.Verify(routeSigned(t, descriptorBody()), routeTrust(), reader())
	if a.State() != detector.StateAdmitted {
		t.Fatalf("the standard descriptor: %s", a.State())
	}
	return a
}
