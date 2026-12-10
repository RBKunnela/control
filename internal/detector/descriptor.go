package detector

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policy/strictjson"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/trust"
)

const (
	// DescriptorKind is the kind a descriptor names.
	DescriptorKind = "detector-descriptor/v1alpha1"
	// DescriptorPayloadType is the DSSE payload type a descriptor is signed
	// under, with the route key or by an operator.
	DescriptorPayloadType = operators.DescriptorPayloadType
	// MaxDescriptorFileBytes bounds a descriptor's envelope. The base64 of
	// the longest body, every identifier at its bound and each of its bytes
	// escaped, and one signature fit within it.
	MaxDescriptorFileBytes = 32768
)

var (
	descriptorMembers = []string{"kind", "detector_id", "public_key", "highest_source", "rule_pack",
		"tenant_id", "project_id", "serial", "not_before", "expires_at"}
	// signerMembers are what an operator's statement adds: the algorithm and
	// the id of the key that signed, which the authenticator judged.
	signerMembers = []string{"alg", "keyId"}
)

// State is what a descriptor's verification answered. It is a closed set;
// the zero State is StateUnknown, which admits nothing.
type State uint8

// The states.
const (
	// StateUnknown is no answer: the trust or the clock to judge by was not
	// given, or the authority's answer was unavailable.
	StateUnknown State = iota
	StateAdmitted
	StateMalformed
	StateBadSignature
	StateUnknownKey
	StateWrongScope
	// StateNotPermitted is an operator's signature whose authorization did
	// not permit the detector act over the descriptor's tenant and project.
	StateNotPermitted
	StateBelowFloor
	// StateSerialReused is the floor's serial with other content.
	StateSerialReused
	StateNotYetValid
	StateExpired
)

var stateNames = [...]string{"unknown", "admitted", "malformed", "bad_signature", "unknown_key", "wrong_scope",
	"not_permitted", "below_floor", "serial_reused", "not_yet_valid", "expired"}

// String is the state's name, as a count names it.
func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return stateNames[StateUnknown]
}

// Descriptor is a descriptor that was read. Only ReadDescriptor and Verify
// make one; only an Admission carries one that was admitted.
type Descriptor struct {
	detectorID           string
	key                  ed25519.PublicKey
	highest              controlv1.FindingSource
	pack                 RulePack
	tenant, project      string
	serial               int64
	notBefore, expiresAt time.Time
	// signed is whether the body carries the signer members, and signerID
	// the keyId they name.
	signed   bool
	signerID string
	digest   string
}

// DetectorID is the detector the descriptor admits.
func (d Descriptor) DetectorID() string { return d.detectorID }

// PublicKey is a copy of the key the detector signs its batches with.
func (d Descriptor) PublicKey() ed25519.PublicKey { return bytes.Clone(d.key) }

// HighestSource is the strongest source a finding of the detector may claim.
func (d Descriptor) HighestSource() controlv1.FindingSource { return d.highest }

// RulePack is the rule pack the detector applies.
func (d Descriptor) RulePack() RulePack { return d.pack }

// Tenant is the tenant of the one project the detector is admitted to.
func (d Descriptor) Tenant() string { return d.tenant }

// Project is the one project the detector is admitted to.
func (d Descriptor) Project() string { return d.project }

// Serial is the descriptor's serial.
func (d Descriptor) Serial() int64 { return d.serial }

// NotBefore is the first instant the descriptor admits.
func (d Descriptor) NotBefore() time.Time { return d.notBefore }

// ExpiresAt is the first instant the descriptor no longer admits.
func (d Descriptor) ExpiresAt() time.Time { return d.expiresAt }

// Digest is "sha256:" and the hex SHA-256 of the descriptor's canonical body.
func (d Descriptor) Digest() string { return d.digest }

// ReadDescriptor reads a descriptor's body, unverified: a reader learns from
// it the tenant and project an operator's signature is to be authorized for.
// A body with the signer members is an operator's statement. It refuses a
// body that is not its own canonical JSON, a member missing, unknown or of a
// value it does not take, a detector id OutsideID refuses, the built-in one
// among them, and a descriptor that stops admitting before it starts.
func ReadDescriptor(body []byte) (Descriptor, error) {
	if !canonical(body) {
		return Descriptor{}, errMalformed
	}
	o, err := object(body, append(append([]string(nil), descriptorMembers...), signerMembers...), descriptorMembers)
	if err != nil {
		return Descriptor{}, err
	}
	d, ok := descriptorValues(o)
	if !ok || !d.notBefore.Before(d.expiresAt) {
		return Descriptor{}, errMalformed
	}
	signer, err := signerOf(o)
	if err != nil {
		return Descriptor{}, err
	}
	d.signed, d.signerID = signer != "", signer
	sum := sha256.Sum256(body)
	d.digest = "sha256:" + hex.EncodeToString(sum[:])
	return d, nil
}

// signerOf is the keyId of an operator's statement, "" for a body with
// neither signer member, and refuses a body with one alone or either not a
// non-empty string.
func signerOf(o strictjson.Object) (string, error) {
	rawAlg, hasAlg := o["alg"]
	rawKeyID, hasKeyID := o["keyId"]
	if !hasAlg && !hasKeyID {
		return "", nil
	}
	alg, algOK := strictjson.String(rawAlg)
	keyID, keyOK := strictjson.String(rawKeyID)
	if !algOK || !keyOK || alg == "" || keyID == "" {
		return "", errMalformed
	}
	return keyID, nil
}

func descriptorValues(o strictjson.Object) (Descriptor, bool) {
	var d Descriptor
	var ok [10]bool
	var kind string
	kind, ok[0] = strictjson.String(o["kind"])
	ok[0] = ok[0] && kind == DescriptorKind
	d.detectorID, ok[1] = outsideID(o["detector_id"])
	d.key, ok[2] = publicKey(o["public_key"])
	d.highest, ok[3] = source(o["highest_source"])
	d.pack, ok[4] = rulePack(o["rule_pack"])
	d.tenant, ok[5] = identifier(o["tenant_id"])
	d.project, ok[6] = identifier(o["project_id"])
	d.serial, ok[7] = serial(o["serial"])
	d.notBefore, ok[8] = instant(o["not_before"])
	d.expiresAt, ok[9] = instant(o["expires_at"])
	if slices.Contains(ok[:], false) {
		return Descriptor{}, false
	}
	return d, true
}

// Trust is what a descriptor's signature is judged by: outside the signed
// authority the route key, and on a signed layout an operator's
// authentication of the descriptor's envelope for operators.ActDetector, the
// authorization of that authentication for the descriptor's tenant and
// project, and the roster's answer, from an operators.Lookup, on the
// descriptor's detector key, all three from one roster document.
type Trust struct {
	RouteKey    ed25519.PublicKey
	Operator    operators.Authentication
	Permission  operators.Permission
	DetectorKey operators.KeyLookup
}

// Floor is the reader's floor: the highest serial it admitted and the digest
// of the descriptor it admitted at it. The zero Floor admits any serial.
type Floor struct {
	Serial int64
	Digest string
}

// Reader is who asks: the one project it reads for, its floor and the time.
type Reader struct {
	Tenant, Project string
	Floor           Floor
	Now             time.Time
}

// Admission is Verify's answer. The zero Admission is StateUnknown and
// carries no descriptor.
type Admission struct {
	state State
	d     Descriptor
}

// State is what the verification answered.
func (a Admission) State() State { return a.state }

// Descriptor is the descriptor admitted, and the zero Descriptor unless the
// state is StateAdmitted.
func (a Admission) Descriptor() Descriptor {
	if a.state != StateAdmitted {
		return Descriptor{}
	}
	return a.d
}

func refused(s State) Admission { return Admission{state: s} }

// Verify judges a descriptor's envelope, the first check that fails
// answering: a trust and a time are given (StateUnknown); the envelope is
// one DSSE envelope of at most MaxDescriptorFileBytes, of the descriptor's
// payload type, with one signature (StateMalformed); the signature is the
// trust's, and on the operator path the envelope's own signature verifies
// under the authenticated key (StateUnknownKey, StateBadSignature, or
// StateUnknown for an authority that did not answer); the body is a
// descriptor (ReadDescriptor), with the signer members exactly when an
// operator signed, whose key is not the one that signed it
// (StateMalformed); on the operator path the roster names no key that is
// the detector's (StateMalformed, or StateUnknown for no answer on that key
// or one from another roster or roster document than the authentication's);
// the operator's authorization was given by the roster that authenticated to
// the authenticated subject and key for the detector act (StateNotPermitted),
// from the same roster document (StateUnknown, so the caller asks again at
// one document), and permits it at the admin level over the descriptor's
// tenant and project (StateNotPermitted, or StateUnknown for an authority
// that did not answer); the descriptor is of
// the reader's tenant and project (StateWrongScope); its serial is at least
// the floor's, and at the floor's its digest is the floor's
// (StateBelowFloor, StateSerialReused); and the reader's time is from
// not_before and before expires_at (StateNotYetValid, StateExpired).
func Verify(raw []byte, t Trust, r Reader) Admission {
	if r.Now.IsZero() || (t.RouteKey != nil) == (t.Operator.State() != operators.AuthUnavailable) {
		return refused(StateUnknown)
	}
	env, err := policykey.ParseEnvelope(raw, MaxDescriptorFileBytes)
	if err != nil || env.PayloadType != DescriptorPayloadType || len(env.Signatures) != 1 {
		return refused(StateMalformed)
	}
	if s := signatureState(env, t); s != StateAdmitted {
		return refused(s)
	}
	d, err := ReadDescriptor(env.Payload)
	if err != nil || !signedAsTrusted(d, t) {
		return refused(StateMalformed)
	}
	if t.RouteKey == nil {
		if s := operatorState(d, t); s != StateAdmitted {
			return refused(s)
		}
	}
	return Admission{state: judge(d, r), d: d}
}

// operatorState holds a descriptor an operator signed to the roster's answer
// on its detector key and to the operator's permission.
func operatorState(d Descriptor, t Trust) State {
	if s := unnamedKey(t.DetectorKey, t.Operator, d); s != StateAdmitted {
		return s
	}
	return permission(t.Operator, t.Permission, d)
}

// signatureState is StateAdmitted when the envelope's one signature is the
// trust's over the descriptor's payload type.
func signatureState(env operators.Envelope, t Trust) State {
	if t.RouteKey != nil {
		sig := env.Signatures[0]
		err := bundle.VerifyBytesAs(DescriptorPayloadType, bytes.Clone(env.Payload), sig.Signature, sig.KeyID,
			bundle.Keyring{policykey.KeyID(t.RouteKey): bytes.Clone(t.RouteKey)})
		switch {
		case err == nil:
			return StateAdmitted
		case errors.Is(err, bundle.ErrUnknownKey), errors.Is(err, bundle.ErrKeySize), errors.Is(err, bundle.ErrWeakKey):
			return StateUnknownKey
		}
		return StateBadSignature
	}
	switch who, sig := t.Operator, env.Signatures[0]; who.State() {
	case operators.AuthAuthenticated:
		if who.Act() != operators.ActDetector || !bytes.Equal(who.Body(), env.Payload) || sig.KeyID != who.KeyID() ||
			who.Verify(DescriptorPayloadType, env.Payload, sig.Signature) != nil {
			return StateBadSignature
		}
		return StateAdmitted
	case operators.AuthRefused:
		if who.Cause() == operators.CauseUnknownKey {
			return StateUnknownKey
		}
		return StateBadSignature
	}
	return StateUnknown
}

// signedAsTrusted holds the body to its signer: the signer members exactly
// when an operator signed, naming that operator's key, and a detector key
// that is not the key that signed, so no one key speaks as both.
func signedAsTrusted(d Descriptor, t Trust) bool {
	if t.RouteKey != nil {
		return !d.signed && !policykey.SameKey(d.key, t.RouteKey)
	}
	return d.signed && d.signerID == t.Operator.KeyID() && policykey.KeyID(d.key) != t.Operator.KeyID()
}

// unnamedKey is StateAdmitted when the roster document that authenticated
// answered, for the detector's own key, that it names no such key: a key the
// roster names speaks for an operator, so it may not also speak for a
// detector. Another document's answer says nothing of this one.
func unnamedKey(k operators.KeyLookup, who operators.Authentication, d Descriptor) State {
	switch {
	case k.KeyID() != policykey.KeyID(d.key) || k.Issuer() != who.Issuer() || k.RosterDigest() != who.RosterDigest():
		return StateUnknown
	case k.State() == trust.StateUnknownKey:
		return StateAdmitted
	case k.State() == trust.StateKey:
		return StateMalformed
	}
	return StateUnknown
}

// permission holds the permission to the authentication beside it: given by
// the roster that authenticated to the subject and the key that signed, for
// the detector act, from the roster document it authenticated under, over
// the descriptor's tenant and project at the admin level. A permission that
// differs from the authentication only in its document is unknown: a roster
// refreshed between the two answers says nothing yet of the operator.
func permission(who operators.Authentication, p operators.Permission, d Descriptor) State {
	g := p.Grant()
	switch {
	case p.State() == operators.PermUnavailable:
		return StateUnknown
	case !forOperator(who, p):
		return StateNotPermitted
	case p.RosterDigest() != who.RosterDigest():
		return StateUnknown
	case g.Tenant != d.tenant || g.Project != d.project || g.Level < trust.LevelAdmin:
		return StateNotPermitted
	}
	return StateAdmitted
}

// forOperator is whether p permits the detector act to the key and subject
// that who authenticated, by the roster that authenticated.
func forOperator(who operators.Authentication, p operators.Permission) bool {
	return p.State() == operators.PermPermitted && p.Issuer() == who.Issuer() && p.Subject() == who.Subject() &&
		p.KeyID() == who.KeyID() && p.Act() == operators.ActDetector
}

// judge holds an authenticated descriptor to the reader's project, floor and
// time.
func judge(d Descriptor, r Reader) State {
	switch {
	case d.tenant != r.Tenant || d.project != r.Project:
		return StateWrongScope
	case d.serial < r.Floor.Serial:
		return StateBelowFloor
	case d.serial == r.Floor.Serial && d.digest != r.Floor.Digest:
		return StateSerialReused
	case r.Now.Before(d.notBefore):
		return StateNotYetValid
	case !r.Now.Before(d.expiresAt):
		return StateExpired
	}
	return StateAdmitted
}
