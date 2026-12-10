package operators

import (
	"context"
	"crypto/ed25519"
	"fmt"

	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/trust"
)

// KeyLookup is a roster's answer on whether it names one public key, under
// any role and with any grant. Only a Lookup builds one, bound to the id of
// the key it asked about and to the roster that answered; the zero KeyLookup
// is unavailable.
type KeyLookup struct {
	state        trust.State
	cause        Cause
	keyID        string
	issuer       string
	rosterDigest string
}

// State is what the roster answered: trust.StateKey for a key it names,
// trust.StateUnknownKey for one it does not, and trust.StateUnavailable for
// no answer.
func (k KeyLookup) State() trust.State { return k.state }

// Cause is why the answer is unavailable.
func (k KeyLookup) Cause() Cause { return k.cause }

// KeyID is the id of the key asked about.
func (k KeyLookup) KeyID() string { return k.keyID }

// Issuer is the roster that answered, named as an Authentication's Issuer
// names it, and "" for no answer.
func (k KeyLookup) Issuer() string { return k.issuer }

// RosterDigest is the digest of the roster that answered, and "" for no
// answer.
func (k KeyLookup) RosterDigest() string { return k.rosterDigest }

// Lookup asks one roster whether it names a public key. Its calls share one
// set of bounds, so its in-flight limit holds across calls.
type Lookup struct {
	roster trust.Roster
	*caller
}

// NewLookup starts a lookup over roster, its calls to the roster held to
// bounds.
func NewLookup(roster trust.Roster, bounds Bounds) (*Lookup, error) {
	if roster == nil {
		return nil, fmt.Errorf("%w: the lookup has no trust roster", ErrConfig)
	}
	c, err := newCaller(bounds)
	if err != nil {
		return nil, err
	}
	return &Lookup{roster: roster, caller: c}, nil
}

// Status is the lookup's kind and how often each cause was answered.
func (l *Lookup) Status() Status {
	if l == nil || l.caller == nil {
		return Status{Kind: string(AuthorizerRoster)}
	}
	return Status{Kind: string(AuthorizerRoster), Counts: l.snapshot()}
}

// LookupKey asks the roster whether it names pub, within the lookup's
// bounds and the caller's context. A roster names a key only under the
// key's own id.
func (l *Lookup) LookupKey(ctx context.Context, pub ed25519.PublicKey) KeyLookup {
	if l == nil || l.caller == nil || l.roster == nil {
		return KeyLookup{cause: CauseRosterUnavailable, keyID: policykey.KeyID(pub)}
	}
	out := l.lookupKey(ctx, policykey.KeyID(pub))
	l.count(out.cause)
	return out
}

func (l *Lookup) lookupKey(ctx context.Context, id string) KeyLookup {
	answer, cause := call(ctx, l.caller, func(ctx context.Context) trust.Answer { return l.roster.Lookup(ctx, id) })
	if cause != CauseNone {
		return KeyLookup{cause: cause, keyID: id}
	}
	switch answer.State() {
	case trust.StateKey, trust.StateUnknownKey:
		return KeyLookup{state: answer.State(), keyID: id, issuer: issuerPrefix + answer.RosterID(), rosterDigest: answer.RosterDigest()}
	}
	return KeyLookup{cause: CauseRosterUnavailable, keyID: id}
}
