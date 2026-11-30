package listenerauth

import (
	"context"
	"fmt"
	"time"
)

// Kind is how a listener authenticates its callers. It is a closed set.
type Kind string

const (
	// KindNone authenticates nobody: every call is the configured
	// principal's. It is the default.
	KindNone Kind = "none"
	// KindTokenFile takes a bearer token whose digest a line of the token
	// file names, unexpired.
	KindTokenFile Kind = "token_file"
)

// Kinds are the kinds this build knows, in the order a reader lists them.
func Kinds() []string { return []string{string(KindNone), string(KindTokenFile)} }

// ParseKind reads a configured kind; every kind this build lacks is
// ErrUnknownKind.
func ParseKind(s string) (Kind, error) {
	switch k := Kind(s); k {
	case KindNone, KindTokenFile:
		return k, nil
	}
	return "", fmt.Errorf("%w: %q", ErrUnknownKind, s)
}

// State is what an authenticator says of one bearer token. The zero value is
// Unavailable, so an answer nobody set authenticates nobody.
type State uint8

const (
	// Unavailable is an answer of an authenticator that could not judge the token.
	Unavailable State = iota
	// Refused is a token that names no principal, or one whose line has expired.
	Refused
	// Authenticated is a token that names PrincipalID until Expires.
	Authenticated
)

func (s State) String() string {
	switch s {
	case Refused:
		return "refused"
	case Authenticated:
		return "authenticated"
	}
	return "unavailable"
}

// Answer is what an authenticator says of one bearer token. PrincipalID and
// Expires are set only when State is Authenticated.
type Answer struct {
	State       State
	PrincipalID string
	Expires     time.Time
}

// Authenticator is the listener-authenticator port: which principal a bearer
// token names.
type Authenticator interface {
	// Authenticate judges bearer, the token without its scheme. An empty
	// token is Refused.
	Authenticate(ctx context.Context, bearer string) Answer
	// Status is what doctor and the health answer print: never a token or a
	// digest.
	Status() Status
}

// Status is an authenticator's kind, how many distinct principals it names
// and how many tokens it has refused since it started.
type Status struct {
	Kind       Kind
	Principals int
	Refusals   uint64
}

// None is the authenticator of KindNone: it names no principal and judges no
// token, so every token is Unavailable to it.
func None() Authenticator { return none{} }

type none struct{}

func (none) Authenticate(context.Context, string) Answer { return Answer{} }
func (none) Status() Status                              { return Status{Kind: KindNone} }

// Error is a refusal by this package, matched with errors.Is.
type Error string

func (e Error) Error() string { return string(e) }

const (
	// ErrUnknownKind is a kind this build does not know.
	ErrUnknownKind Error = "listenerauth: no such authenticator kind"
	// ErrFile is a token file that is not a regular file of this account,
	// is a link, or that its group or others may read or write.
	ErrFile Error = "listenerauth: the token file is not one this plane takes"
	// ErrFormat is a token file whose text this build does not read.
	ErrFormat Error = "listenerauth: the token file is malformed"
	// ErrDuplicate is a token file naming one digest on two lines.
	ErrDuplicate Error = "listenerauth: the token file names one digest twice"
	// ErrNoClock is a token file authenticator with no clock to judge an
	// expiry by.
	ErrNoClock Error = "listenerauth: no clock"
)
