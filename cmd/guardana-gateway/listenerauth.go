package main

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/guardana/control/internal/gateway"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/listenerauth"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/reaction"
)

// doctorListenerAuth is the key doctor reports the listener authenticator
// under.
const doctorListenerAuth = "listener.authenticator"

// authnStrength is what a principal the token file authenticated records as
// its authentication strength.
const authnStrength = "bearer"

// authenticates reports whether cfg's listener authenticates its callers.
func authenticates(cfg *gatewayconfig.Config) bool {
	return cfg.Listener.AuthenticatorKind == string(listenerauth.KindTokenFile)
}

// principalSource is where the pipeline takes a call's principal from: the
// token's on a listener that authenticates, none on the enforcement API,
// whose adapter stamps the configured principal on every call and whose
// request names none, and the configured one otherwise.
func principalSource(cfg *gatewayconfig.Config) gateway.PrincipalSource {
	switch {
	case authenticates(cfg):
		return gateway.SourceAuthenticated
	case cfg.Listener.Kind == gatewayconfig.ListenerEnforceAPI:
		return gateway.SourceUnauthenticated
	}
	return gateway.SourceConfigured
}

// The reasons a principal stop or pause reaches other calls than the
// configured principal's rule says.
const (
	reachUnauthenticated = "the enforcement API authenticates no caller, so no call carries a principal"
	reachConfigured      = "listener.principal.id, which no authenticated call carries"
	reachUnnamed         = "no unexpired token line names it"
	reachTokensUnread    = "the token file was not read"
)

// tokenNames is what the token file authenticator says of the principals its
// lines name.
type tokenNames interface {
	Names(id string, now time.Time) bool
}

// principalReach is the share of cfg's plane's calls a principal stop or
// pause of the listener's tenant naming id matches at now, and why where the
// listener does not make every call the configured principal's: on the
// enforcement API every call, since none carries a principal; under a token
// file the calls of id where an unexpired line of a names it, and none for
// the configured principal or one no such line names; and otherwise every
// call or none, by whether id is the configured principal. Under a token
// file that a does not answer for, it is none and unread.
func principalReach(cfg *gatewayconfig.Config, a listenerauth.Authenticator, id string, now time.Time) cover {
	switch {
	case principalSource(cfg) == gateway.SourceUnauthenticated:
		return cover{coverAll, reachUnauthenticated}
	case !authenticates(cfg):
		return cover{share: allOrNone(id == cfg.Listener.PrincipalID)}
	case id == cfg.Listener.PrincipalID:
		return cover{coverNone, reachConfigured}
	}
	names, ok := a.(tokenNames)
	switch {
	case !ok:
		return cover{coverNone, reachTokensUnread}
	case !names.Names(id, now):
		return cover{coverNone, reachUnnamed}
	}
	return cover{share: coverSome}
}

// openListenerAuth is the authenticator cfg names: none, or the token file
// read once, now. A token file with a line naming listener.principal.id is
// refused: the stops and pauses of that principal were written for every call
// of the plane, and one caller would carry it.
func openListenerAuth(cfg *gatewayconfig.Config) (listenerauth.Authenticator, error) {
	if !authenticates(cfg) {
		return listenerauth.None(), nil
	}
	a, err := listenerauth.Load(cfg.Resolve(cfg.Listener.AuthenticatorTokenFile), time.Now)
	if err != nil {
		return nil, fmt.Errorf("listener.authenticator.token_file: %w", err)
	}
	if at, named := a.LineOf(cfg.Listener.PrincipalID); named {
		return nil, fmt.Errorf("listener.authenticator.token_file: line %d names principal %s, which is listener.principal.id; give that caller another principal id",
			at, oneLine(cfg.Listener.PrincipalID))
	}
	return a, nil
}

type answerKey struct{}

// listenerBearer answers 401 to a request whose one Authorization header is
// not a bearer token a takes, and 503 when a cannot judge it, before anything
// behind it runs; every other request goes on with the principal a named
// bound as the library's token information. A request with two
// Authorization headers is refused, as is one with none: which of two a hop
// reads is not this plane's to choose.
func listenerBearer(a listenerauth.Authenticator) func(http.Handler) http.Handler {
	require := auth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
		answer, ok := ctx.Value(answerKey{}).(listenerauth.Answer)
		if !ok || answer.State != listenerauth.Authenticated {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: answer.PrincipalID, Expiration: answer.Expires}, nil
	}, nil)
	return func(next http.Handler) http.Handler {
		inner := require(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			answer := a.Authenticate(r.Context(), bearerToken(r.Header))
			switch answer.State {
			case listenerauth.Authenticated:
				inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), answerKey{}, answer)))
			case listenerauth.Refused:
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "the request carries no bearer token this listener takes", http.StatusUnauthorized)
			default:
				http.Error(w, "the listener cannot authenticate the request", http.StatusServiceUnavailable)
			}
		})
	}
}

// bearerToken is the token of h's one Authorization header of the bearer
// scheme, and empty for any other header, two of them or none.
func bearerToken(h http.Header) string {
	values := h.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return ""
	}
	return token
}

// listenerStopsLapse refuses, on a plane whose listener authenticates, an
// active principal stop of the listener's tenant whose subject is
// listener.principal.id. Written while every call of the plane was that
// principal's, it would match no authenticated caller, so the stop would
// lapse unseen; the operator lifts it or turns the authenticator off.
func listenerStopsLapse(cfg *gatewayconfig.Config, entries []reaction.Entry, now time.Time) error {
	if !authenticates(cfg) {
		return nil
	}
	for _, e := range entries {
		t := e.Target()
		if t.Scope != reaction.ScopePrincipal || e.TenantID != cfg.ListenerTenant() || t.Subject != cfg.Listener.PrincipalID || !e.ActiveAt(now, now) {
			continue
		}
		return fmt.Errorf("reaction.stops: stop %s names principal %s, listener.principal.id, which an authenticated listener's calls no longer carry, "+
			"so it would stop nobody; lift it with stops lift --principal %s, or set listener.authenticator.kind to none",
			oneLine(e.EntryID), oneLine(t.Subject), oneLine(t.Subject))
	}
	return nil
}

// checkListenerStops is listenerStopsLapse over the stop list a serving
// plane opened, as its first read found it.
func (p *plane) checkListenerStops(now time.Time) error {
	if p.stops == nil || p.stops.poller == nil {
		return nil
	}
	return listenerStopsLapse(p.cfg, p.stops.poller.Current().Entries(), now)
}

// checkListener refuses a start over a stop or a pause an authenticating
// listener's calls would let lapse, as checkListenerStops and
// checkListenerPauses find them.
func (p *plane) checkListener(now time.Time) error {
	if err := p.checkListenerStops(now); err != nil {
		return err
	}
	return p.checkListenerPauses()
}

// listenerPausesLapse refuses, on a plane whose listener authenticates, a
// pause entry of the principal listener.principal.id names. Written while
// every call of the plane was that principal's, it would pause no
// authenticated caller, the unsafe failure of an emergency control; the
// operator removes it or turns the authenticator off.
func listenerPausesLapse(cfg *gatewayconfig.Config, entries []pause.Entry) error {
	if !authenticates(cfg) {
		return nil
	}
	for _, e := range entries {
		if e.Scope.Kind != pause.ScopePrincipal || e.Scope.ID != cfg.Listener.PrincipalID {
			continue
		}
		return fmt.Errorf("pause.file: pause entry %s names principal %s, listener.principal.id, which an authenticated listener's calls do not carry, "+
			"so it would pause nobody; remove it with pause remove %s %s, or set listener.authenticator.kind to none",
			oneLine(e.ID), oneLine(e.Scope.ID), filepath.ToSlash(cfg.Resolve(cfg.Pause.File)), oneLine(e.ID))
	}
	return nil
}

// checkListenerPauses is listenerPausesLapse over the pause file a serving
// plane opened, as its first read found it.
func (p *plane) checkListenerPauses() error {
	if p.poller == nil {
		return nil
	}
	return listenerPausesLapse(p.cfg, p.poller.Current().Entries())
}

// listenerAuthenticator reports the listener's authenticator: none, or the
// token file it reads, the principals it names and the requests it refused.
// A file the plane would refuse fails here. No token or digest is printed.
func (d *examination) listenerAuthenticator(context.Context) (string, string, string) {
	a, err := openListenerAuth(d.cfg)
	if err != nil {
		return verdictFail, doctorListenerAuth, err.Error() + "; run refuses to start on it"
	}
	d.listenerAuth = a
	s := a.Status()
	switch {
	case s.Kind == listenerauth.KindNone && principalSource(d.cfg) == gateway.SourceUnauthenticated:
		return verdictOK, doctorListenerAuth, "none: the enforcement API authenticates no caller, so a principal stop or pause covers every call"
	case s.Kind == listenerauth.KindNone:
		return verdictOK, doctorListenerAuth, fmt.Sprintf("none: every call is listener.principal.id's, %s", oneLine(d.cfg.Listener.PrincipalID))
	}
	return verdictOK, doctorListenerAuth, fmt.Sprintf(
		"token_file %s names %d principal(s), read at start only; a principal stop and pause match the principal a call's token names",
		filepath.ToSlash(d.cfg.Resolve(d.cfg.Listener.AuthenticatorTokenFile)), s.Principals)
}

// listenerStatus is the status of the plane's listener authenticator.
func (p *plane) listenerStatus() listenerauth.Status {
	if p.listenerAuth == nil {
		return listenerauth.None().Status()
	}
	return p.listenerAuth.Status()
}

// listenerHealth is the listener authenticator as the health answer gives
// it: its kind, the principals it names, the requests it refused, and where
// a principal stop or pause takes a call's principal from.
func listenerHealth(s listenerauth.Status, source gateway.PrincipalSource) map[string]any {
	return map[string]any{"authenticator": string(s.Kind), "principals": s.Principals, "refused": s.Refusals,
		"principal_source": sourceName(source)}
}

// sourceName is how the health answer names a principal source: configured,
// authenticated, or none, where no call carries a principal.
func sourceName(s gateway.PrincipalSource) string {
	switch s {
	case gateway.SourceConfigured:
		return "configured"
	case gateway.SourceAuthenticated:
		return "authenticated"
	}
	return "none"
}
