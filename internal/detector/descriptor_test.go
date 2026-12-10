package detector_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policykey"
)

func TestAnAdmittedDescriptorSaysWhatItsBodySays(t *testing.T) {
	raw := routeSigned(t, descriptorBody())
	d := admitted(t).Descriptor()
	sum := sha256.Sum256(canonicalBody(t, descriptorBody()))
	switch {
	case d.DetectorID() != "acme-scan" || !bytes.Equal(d.PublicKey(), public("acme")):
		t.Errorf("detector %q key %x", d.DetectorID(), d.PublicKey())
	case d.HighestSource() != controlv1.FindingSource_FINDING_SOURCE_HEURISTIC:
		t.Errorf("highest source %v", d.HighestSource())
	case d.RulePack() != detector.RulePack{ID: "acme-rules", Version: "7", Digest: packDigest}:
		t.Errorf("rule pack %+v", d.RulePack())
	case d.Tenant() != "t1" || d.Project() != "A" || d.Serial() != 3:
		t.Errorf("scope %s/%s serial %d", d.Tenant(), d.Project(), d.Serial())
	case !d.NotBefore().Equal(notBefore) || !d.ExpiresAt().Equal(expiresAt):
		t.Errorf("window %v to %v", d.NotBefore(), d.ExpiresAt())
	case d.Digest() != "sha256:"+hex.EncodeToString(sum[:]):
		t.Errorf("digest %s", d.Digest())
	}
	if len(raw) > detector.MaxDescriptorFileBytes {
		t.Fatalf("the standard descriptor's envelope is %d bytes", len(raw))
	}
}

// TestTheZeroAnswerAdmitsNothing: the zero Admission, and an answer with no
// trust or no time to judge by, is unknown and carries no descriptor.
func TestTheZeroAnswerAdmitsNothing(t *testing.T) {
	raw := routeSigned(t, descriptorBody())
	noClock := reader()
	noClock.Now = time.Time{}
	for name, a := range map[string]detector.Admission{
		"zero":     {},
		"no trust": detector.Verify(raw, detector.Trust{}, reader()),
		"no time":  detector.Verify(raw, routeTrust(), noClock),
	} {
		if a.State() != detector.StateUnknown || a.Descriptor().DetectorID() != "" {
			t.Errorf("%s: %s with detector %q", name, a.State(), a.Descriptor().DetectorID())
		}
	}
	if detector.StateUnknown.String() != "unknown" || detector.State(200).String() != "unknown" {
		t.Errorf("an unknown state is named %q", detector.State(200).String())
	}
}

// TestEachDefectIsMalformed: one change at a time to the standard
// descriptor, each refused as malformed.
func TestEachDefectIsMalformed(t *testing.T) {
	cases := map[string]map[string]any{
		"the built-in detector":         {"detector_id": detector.Builtin},
		"another kind":                  {"kind": "detector-descriptor/v1alpha2"},
		"an unknown member":             {"plane_id": "p"},
		"a member missing":              {"rule_pack": nil},
		"an unspecified source":         {"highest_source": "FINDING_SOURCE_UNSPECIFIED"},
		"a source by number":            {"highest_source": int64(2)},
		"a serial of zero":              {"serial": int64(0)},
		"a negative serial":             {"serial": int64(-1)},
		"a window that never opens":     {"expires_at": notBefore.Format(time.RFC3339)},
		"a window that closes first":    {"expires_at": notBefore.Add(-time.Second).Format(time.RFC3339)},
		"a time with a fraction":        {"not_before": "2026-12-01T00:00:00.5Z"},
		"a time in another zone":        {"not_before": "2026-12-01T01:00:00+01:00"},
		"a time at a zero offset":       {"not_before": "2026-12-01T00:00:00+00:00"},
		"a time with a lower-case z":    {"not_before": "2026-12-01T00:00:00z"},
		"a time with a space":           {"not_before": "2026-12-01 00:00:00Z"},
		"a time of a short year":        {"not_before": "226-12-01T00:00:00Z"},
		"a key of 31 bytes":             {"public_key": policykey.FormatPublic(public("acme")[:31])},
		"the route key as the detector": {"public_key": policykey.FormatPublic(public("route"))},
		"a pack digest without sha256":  {"rule_pack": map[string]any{"pack_id": "p", "version": "1", "digest": strings.Repeat("1", 64)}},
		"a pack with a member more":     {"rule_pack": map[string]any{"pack_id": "p", "version": "1", "digest": packDigest, "x": "y"}},
		"signer members on a route key": {"alg": "ed25519", "keyId": idOf("route")},
		"a keyId not a string":          {"alg": "ed25519", "keyId": int64(5)},
		"an alg alone":                  {"alg": "ed25519"},
		"an empty tenant":               {"tenant_id": ""},
	}
	for name, change := range cases {
		a := detector.Verify(routeSigned(t, with(descriptorBody(), change)), routeTrust(), reader())
		if a.State() != detector.StateMalformed {
			t.Errorf("%s: %s, want malformed", name, a.State())
		}
	}
}

// TestADetectorIDHasOneSpelling: the built-in id in another case, with a
// long s or a fullwidth s, and an id out of the lower-case ASCII form or past
// 64 bytes are malformed; ids of that form up to the bound are admitted.
func TestADetectorIDHasOneSpelling(t *testing.T) {
	for _, id := range []string{"Supervise", "SUPERVISE", "\u017fupervise", "\uff53upervise", "acme-Scan", "-acme", ".acme", "_acme",
		"acme scan", "acme/scan", "acme:scan", strings.Repeat("a", 65)} {
		a := detector.Verify(routeSigned(t, with(descriptorBody(), map[string]any{"detector_id": id})), routeTrust(), reader())
		if a.State() != detector.StateMalformed {
			t.Errorf("detector id %q: %s, want malformed", id, a.State())
		}
	}
	for _, id := range []string{"a", "7", "acme-scan.v2_x", "supervise2", "z9._-", strings.Repeat("a", 64)} {
		a := detector.Verify(routeSigned(t, with(descriptorBody(), map[string]any{"detector_id": id})), routeTrust(), reader())
		if a.State() != detector.StateAdmitted || a.Descriptor().DetectorID() != id {
			t.Errorf("detector id %q: %s, want admitted", id, a.State())
		}
	}
}

func TestAnEnvelopeOutOfShapeIsMalformed(t *testing.T) {
	body := canonicalBody(t, descriptorBody())
	notCanonical := append([]byte(" "), body...)
	two := envelope(t, detector.DescriptorPayloadType, body, "route", idOf("route"))
	cases := map[string][]byte{
		"not an envelope":             []byte(`{"kind":"detector-descriptor/v1alpha1"}`),
		"a route's payload type":      envelope(t, "application/vnd.agent-reaction-route+json", body, "route", idOf("route")),
		"a body not canonical":        envelope(t, detector.DescriptorPayloadType, notCanonical, "route", idOf("route")),
		"two signatures":              twoSignatures(t, two),
		"an envelope past the bound":  padded(t, two, detector.MaxDescriptorFileBytes+1),
		"a body that is not a member": envelope(t, detector.DescriptorPayloadType, []byte(`[]`), "route", idOf("route")),
	}
	for name, raw := range cases {
		if a := detector.Verify(raw, routeTrust(), reader()); a.State() != detector.StateMalformed {
			t.Errorf("%s: %s, want malformed", name, a.State())
		}
	}
	if a := detector.Verify(padded(t, two, detector.MaxDescriptorFileBytes), routeTrust(), reader()); a.State() != detector.StateAdmitted {
		t.Errorf("an envelope at the bound: %s, want admitted", a.State())
	}
}

// padded is raw with white space before its closing brace up to n bytes.
func padded(t *testing.T, raw []byte, n int) []byte {
	t.Helper()
	raw = bytes.TrimRight(raw, "\n")
	if len(raw) > n {
		t.Fatalf("an envelope of %d bytes, past %d", len(raw), n)
	}
	return append(append(append([]byte(nil), raw[:len(raw)-1]...), bytes.Repeat([]byte(" "), n-len(raw))...), '}')
}

func twoSignatures(t *testing.T, raw []byte) []byte {
	t.Helper()
	env, err := policykey.ParseEnvelope(raw, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	env.Signatures = append(env.Signatures, env.Signatures[0])
	return marshal(t, env)
}

// TestOnlyTheRouteKeySigns: a key of the right length that is not the
// route key is an unknown key under its own id and a bad signature under
// the route key's id; a body changed after signing is a bad signature.
func TestOnlyTheRouteKeySigns(t *testing.T) {
	body := canonicalBody(t, descriptorBody())
	env, err := policykey.ParseEnvelope(envelope(t, detector.DescriptorPayloadType, body, "route", idOf("route")), 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	env.Payload = canonicalBody(t, with(descriptorBody(), map[string]any{"highest_source": "FINDING_SOURCE_DETERMINISTIC"}))
	cases := map[string]struct {
		raw  []byte
		want detector.State
	}{
		"another key under its own id":   {envelope(t, detector.DescriptorPayloadType, body, "mallory", idOf("mallory")), detector.StateUnknownKey},
		"another key under the route id": {envelope(t, detector.DescriptorPayloadType, body, "mallory", idOf("route")), detector.StateBadSignature},
		"a raised cap after signing":     {marshal(t, env), detector.StateBadSignature},
		"the detector's own key":         {envelope(t, detector.DescriptorPayloadType, body, "acme", idOf("acme")), detector.StateUnknownKey},
	}
	for name, c := range cases {
		if a := detector.Verify(c.raw, routeTrust(), reader()); a.State() != c.want {
			t.Errorf("%s: %s, want %s", name, a.State(), c.want)
		}
	}
}

func TestADescriptorOfAnotherProjectIsWrongScope(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"another tenant":  {"tenant_id": "t2"},
		"another project": {"project_id": "B"},
	} {
		if a := detector.Verify(routeSigned(t, with(descriptorBody(), change)), routeTrust(), reader()); a.State() != detector.StateWrongScope {
			t.Errorf("%s: %s, want wrong scope", name, a.State())
		}
	}
}

// TestTheFloorRefusesAnOlderSerialAndOtherContentAtItsOwn: at the floor's
// serial only the floor's digest is admitted; below it nothing; above it
// anything.
func TestTheFloorRefusesAnOlderSerialAndOtherContentAtItsOwn(t *testing.T) {
	digest := admitted(t).Descriptor().Digest()
	widened := routeSigned(t, with(descriptorBody(), map[string]any{"highest_source": "FINDING_SOURCE_DETERMINISTIC"}))
	cases := []struct {
		name  string
		raw   []byte
		floor detector.Floor
		want  detector.State
	}{
		{"no floor", routeSigned(t, descriptorBody()), detector.Floor{}, detector.StateAdmitted},
		{"the floor itself", routeSigned(t, descriptorBody()), detector.Floor{Serial: 3, Digest: digest}, detector.StateAdmitted},
		{"other content at the floor", widened, detector.Floor{Serial: 3, Digest: digest}, detector.StateSerialReused},
		{"a floor that knows no digest", routeSigned(t, descriptorBody()), detector.Floor{Serial: 3}, detector.StateSerialReused},
		{"one below the floor", routeSigned(t, descriptorBody()), detector.Floor{Serial: 4, Digest: digest}, detector.StateBelowFloor},
		{"one above the floor", widened, detector.Floor{Serial: 2, Digest: digest}, detector.StateAdmitted},
		{"the largest serial", routeSigned(t, with(descriptorBody(), map[string]any{"serial": int64(policy.MaxSerial)})),
			detector.Floor{Serial: policy.MaxSerial - 1, Digest: digest}, detector.StateAdmitted},
	}
	for _, c := range cases {
		r := reader()
		r.Floor = c.floor
		if a := detector.Verify(c.raw, routeTrust(), r); a.State() != c.want {
			t.Errorf("%s: %s, want %s", c.name, a.State(), c.want)
		}
	}
}

// TestTheWindowOpensAtNotBeforeAndClosesAtExpiresAt, each at its exact
// bound.
func TestTheWindowOpensAtNotBeforeAndClosesAtExpiresAt(t *testing.T) {
	raw := routeSigned(t, descriptorBody())
	for _, c := range []struct {
		now  time.Time
		want detector.State
	}{
		{notBefore.Add(-time.Nanosecond), detector.StateNotYetValid},
		{notBefore, detector.StateAdmitted},
		{expiresAt.Add(-time.Nanosecond), detector.StateAdmitted},
		{expiresAt, detector.StateExpired},
	} {
		r := reader()
		r.Now = c.now
		if a := detector.Verify(raw, routeTrust(), r); a.State() != c.want {
			t.Errorf("at %v: %s, want %s", c.now, a.State(), c.want)
		}
	}
}

func TestReadDescriptorRefusesASignerWithoutItsAlgorithm(t *testing.T) {
	if _, err := detector.ReadDescriptor(canonicalBody(t, with(descriptorBody(), map[string]any{"keyId": "k"}))); err == nil {
		t.Errorf("a keyId without alg was read")
	}
	if _, err := detector.ReadDescriptor(canonicalBody(t, with(descriptorBody(), map[string]any{"alg": "ed25519", "keyId": "k"}))); err != nil {
		t.Errorf("an operator's statement: %v", err)
	}
}
