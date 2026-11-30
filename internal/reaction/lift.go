package reaction

import (
	"bytes"
	"fmt"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/strictjson"
)

const (
	// LiftKind is the kind of a lift signed with a v1alpha4 route's lift
	// key, the one kind such a lift may name.
	LiftKind = "reaction-lift/v1alpha4"
	// MaxLiftBytes bounds a lift's payload.
	MaxLiftBytes = 4096
	// MaxListIDBytes bounds the list id a lift names.
	MaxListIDBytes = 128
	// MaxRunIDBytes bounds the run id a stop or a lift names.
	MaxRunIDBytes = 64
)

const (
	memberListID      = "list_id"
	memberRouteDigest = "route_digest"
	memberRunID       = "run_id"
	memberThrough     = "through_line"
)

// liftMembers is every member of a v1alpha4 lift, each required.
var liftMembers = []string{memberKind, memberListID, memberRouteDigest, memberScope, memberSubject, memberThrough}

// Lift is the signed body of a v1alpha4 lift: it ends every stop of one
// scope and subject on one list, under one route, up to and including one
// line of that list.
type Lift struct {
	ListID      string
	RouteDigest string
	Scope       string
	Subject     string
	ThroughLine int64
}

// Payload is l's canonical bytes, the bytes a lift signature covers. It
// refuses a lift VerifyLift would not read back as l.
func (l Lift) Payload() ([]byte, error) {
	body, err := canon.Canonicalize(map[string]any{
		memberKind:        LiftKind,
		memberListID:      l.ListID,
		memberRouteDigest: l.RouteDigest,
		memberScope:       l.Scope,
		memberSubject:     l.Subject,
		memberThrough:     l.ThroughLine,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLiftValue, canon.ErrUnsupportedValue)
	}
	back, err := readLift(body)
	if err != nil {
		return nil, err
	}
	if back != l {
		return nil, ErrLiftNotCanonical
	}
	return body, nil
}

// readLift reads a lift's body, which must be its own canonical form: its
// scope is one the grammar names and its subject an identifier within that
// scope's bound.
func readLift(body []byte) (Lift, error) {
	if n := len(body); n > MaxLiftBytes {
		return Lift{}, fmt.Errorf("%w: %d bytes, limit %d", ErrLiftTooLarge, n, MaxLiftBytes)
	}
	refusals := docRefusals{json: ErrLiftJSON, repeated: ErrLiftRepeated, kind: ErrLiftKind, member: ErrLiftMember}
	o, err := readDoc(body, LiftKind, refusals, liftMembers, liftMembers)
	if err != nil {
		return Lift{}, err
	}
	var l Lift
	var ok bool
	if l.ListID, ok = identifier(o[memberListID], MaxListIDBytes); !ok {
		return Lift{}, fmt.Errorf("%w: %s", ErrLiftValue, memberListID)
	}
	if l.RouteDigest, ok = strictjson.String(o[memberRouteDigest]); !ok || !canon.ValidDigest(l.RouteDigest) {
		return Lift{}, fmt.Errorf("%w: %s", ErrLiftValue, memberRouteDigest)
	}
	if l.Scope, l.Subject, err = liftTarget(o); err != nil {
		return Lift{}, err
	}
	if l.ThroughLine, ok = integer(o[memberThrough], 1, policy.MaxSerial); !ok {
		return Lift{}, ErrLiftLine
	}
	canonical, err := canonicalOf(body, ErrLiftJSON)
	if err != nil {
		return Lift{}, err
	}
	if !bytes.Equal(canonical, body) {
		return Lift{}, ErrLiftNotCanonical
	}
	return l, nil
}
