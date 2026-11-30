package reaction

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
)

const (
	memberPayloadType  = "payloadType"
	memberPayload      = "payload"
	memberSignatures   = "signatures"
	memberSigKeyID     = "keyid"
	memberSigSignature = "sig"
)

// ErrLineMarshal is a line its writer would not read back as itself.
const ErrLineMarshal Error = "reaction: the line would not read back as itself"

// Marshal is the header's line in a 4.0 list, its newline left out,
// refused unless ParseLine reads it back as h.
func (h Header) Marshal() ([]byte, error) {
	if h.Signed != (HeaderSigned{}) {
		return nil, fmt.Errorf("%w: a signed header is the line of its signed envelope (SignedHeaderLine)", ErrLineMarshal)
	}
	return marshalLine(Line{Kind: KindHeader, Header: h}, map[string]any{
		memberKind: kindHeader, memberVersion: ListVersion, memberListID: h.ListID, memberRouteID: h.RouteID,
		memberRouteSerial: h.RouteSerial, memberRouteDigest: h.RouteDigest,
	})
}

// Marshal is the stop's line in a list an operator signed, its newline left
// out: 3.0 when it names a subject, 2.0 when it does not. MarshalFor writes
// the line of a list of any route.
func (s Stop) Marshal() ([]byte, error) { return s.marshalAt(signedVersion(s.Subject)) }

// MarshalFor is the stop's line in a list judged against a route of format
// f, its newline left out, refused unless ParseLine reads it back as s: an
// entry id that is not EntryID's of the finding id, or a time that is not a
// whole second, among the rest.
func (s Stop) MarshalFor(f RouteFormat) ([]byte, error) {
	v, err := listVersion(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLineMarshal, err)
	}
	return s.marshalAt(v)
}

func (s Stop) marshalAt(v string) ([]byte, error) {
	members := map[string]any{
		memberKind: kindStop, memberVersion: v, memberEntryID: s.EntryID, memberTenantID: s.TenantID,
		memberRunID: s.RunID, memberFindingID: s.FindingID, memberProcedure: s.ProcedureID,
		memberProcVersion: s.ProcedureVersion, memberProcDigest: s.ProcedureDigest, memberRuleID: s.RuleID,
		memberRuleVer: s.RuleVersion, memberCreatedAt: policy.FormatIssuedAt(s.CreatedAt),
		memberExpiresAt: policy.FormatIssuedAt(s.ExpiresAt), memberProjectID: s.ProjectID, memberScope: s.Scope,
	}
	if scoped(v) {
		members[memberSubject] = s.Subject
	}
	return marshalLine(Line{Kind: KindStop, Stop: s}, members)
}

// signedVersion is the version of a line an operator signed: 3.0 for a
// line naming subject, 2.0 for one that names none.
func signedVersion(subject string) string {
	if subject != "" {
		return SignedListVersionV3
	}
	return SignedListVersion
}

// Marshal is the covered line in a list an operator signed, as Stop.Marshal
// picks its version.
func (c Covered) Marshal() ([]byte, error) { return c.marshalAt(signedVersion(c.Subject)) }

// MarshalFor is the covered line in a list judged against a route of format
// f, its newline left out, refused unless ParseLine reads it back as c.
func (c Covered) MarshalFor(f RouteFormat) ([]byte, error) {
	v, err := listVersion(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLineMarshal, err)
	}
	return c.marshalAt(v)
}

func (c Covered) marshalAt(v string) ([]byte, error) {
	members := map[string]any{
		memberKind: kindCovered, memberVersion: v, memberFindingID: c.FindingID, memberTenantID: c.TenantID,
		memberRunID: c.RunID, memberCreatedAt: policy.FormatIssuedAt(c.CreatedAt), memberProjectID: c.ProjectID,
	}
	if scoped(v) {
		members[memberScope], members[memberSubject] = c.Scope, c.Subject
	}
	return marshalLine(Line{Kind: KindCovered, Covered: c}, members)
}

// Marshal is the lift line, its newline left out, refused unless ParseLine
// reads it back as l. It checks no signature: Judge does.
func (l LiftLine) Marshal() ([]byte, error) {
	members := map[string]any{
		memberKind: kindLift, memberVersion: SignedListVersion, memberRunID: l.RunID, memberThrough: l.ThroughLine,
		memberEnvelope: envelopeMembers(l.Envelope),
	}
	// A lift naming a scope goes in a 4.0 list when the lift key signed it
	// and in a 3.0 list when an operator did; a lift of a run alone is an
	// operator's in a 2.0 list.
	if l.Scope != "" || l.Subject != "" {
		delete(members, memberRunID)
		members[memberVersion], members[memberScope], members[memberSubject] = SignedListVersionV3, l.Scope, l.Subject
		if l.Envelope.PayloadType == LiftPayloadType {
			members[memberVersion] = ListVersion
		}
	}
	return marshalLine(Line{Kind: KindLift, Lift: l}, members)
}

// envelopeMembers is env as a line spells it.
func envelopeMembers(env Envelope) map[string]any {
	sigs := make([]any, 0, len(env.Signatures))
	for _, s := range env.Signatures {
		sigs = append(sigs, map[string]any{
			memberSigKeyID: s.KeyID, memberSigSignature: base64.StdEncoding.EncodeToString(s.Signature),
		})
	}
	return map[string]any{
		memberPayloadType: env.PayloadType,
		memberPayload:     base64.StdEncoding.EncodeToString(env.Payload),
		memberSignatures:  sigs,
	}
}

func marshalLine(want Line, members map[string]any) ([]byte, error) {
	raw, err := canon.Canonicalize(members)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLineMarshal, canon.ErrUnsupportedValue)
	}
	got, err := ParseLine(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLineMarshal, err)
	}
	if !sameLine(got, want) {
		return nil, ErrLineMarshal
	}
	return raw, nil
}

func sameLine(a, b Line) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case KindHeader:
		return a.Header == b.Header
	case KindStop:
		return sameStop(a.Stop, b.Stop)
	case KindCovered:
		x, y := a.Covered, b.Covered
		times := x.CreatedAt.Equal(y.CreatedAt)
		x.CreatedAt, y.CreatedAt = time.Time{}, time.Time{}
		return times && x == y
	case KindLift:
		x, y := a.Lift, b.Lift
		return x.RunID == y.RunID && x.Scope == y.Scope && x.Subject == y.Subject && x.ThroughLine == y.ThroughLine &&
			sameEnvelope(x.Envelope, y.Envelope)
	}
	return false
}

func sameStop(a, b Stop) bool {
	times := a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
	a.CreatedAt, a.ExpiresAt, b.CreatedAt, b.ExpiresAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	return times && a == b
}

func sameEnvelope(a, b Envelope) bool {
	if a.PayloadType != b.PayloadType || !bytes.Equal(a.Payload, b.Payload) || len(a.Signatures) != len(b.Signatures) {
		return false
	}
	for i := range a.Signatures {
		if a.Signatures[i].KeyID != b.Signatures[i].KeyID || !bytes.Equal(a.Signatures[i].Signature, b.Signatures[i].Signature) {
			return false
		}
	}
	return true
}
