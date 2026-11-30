package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/listenerauth"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/reaction"
)

// The three planes a principal stop or pause is judged on: an MCP listener
// that authenticates nobody, one that authenticates from a token file, and
// the enforcement API.
const (
	reachNone           = "an MCP listener without an authenticator"
	reachAuthenticating = "an MCP listener that authenticates each caller"
	reachEnforce        = "the enforcement API"
)

// reachConfig is a plane of tenant acme whose listener is the configured
// principal agent-runner and agent orders-assistant, on the plane named.
func reachConfig(plane string) *gatewayconfig.Config {
	cfg := &gatewayconfig.Config{TenantID: "acme", ProjectID: "orders"}
	cfg.Listener.Kind, cfg.Listener.AuthenticatorKind = gatewayconfig.ListenerStatelessHTTP, "none"
	cfg.Listener.PrincipalID, cfg.Listener.AgentID = "agent-runner", "orders-assistant"
	switch plane {
	case reachAuthenticating:
		cfg.Listener.AuthenticatorKind = "token_file"
	case reachEnforce:
		cfg.Listener.Kind = gatewayconfig.ListenerEnforceAPI
	}
	return cfg
}

// reachNow is the instant every report below is made at.
var reachNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// reachTokens is a token file authenticator naming alice until an hour after
// reachNow, and bob, whose one line expired an hour before it.
func reachTokens(t *testing.T) listenerauth.Authenticator {
	t.Helper()
	a, err := listenerauth.New([]listenerauth.Line{
		{PrincipalID: "alice", Digest: [32]byte{1}, Expires: reachNow.Add(time.Hour)},
		{PrincipalID: "bob", Digest: [32]byte{2}, Expires: reachNow.Add(-time.Hour)},
	}, func() time.Time { return reachNow })
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// reachAuth is the authenticator a plane of each kind holds: none, or the
// token file of reachTokens.
func reachAuth(t *testing.T, plane string) listenerauth.Authenticator {
	t.Helper()
	if plane == reachAuthenticating {
		return reachTokens(t)
	}
	return listenerauth.None()
}

// TestAPrincipalStopIsUnheldOnlyWhereNoCallCarriesItsPrincipal: without an
// authenticator only a stop of the configured principal is held; with a
// token file a stop of a principal an unexpired line names is held, and one
// of the configured principal, of mallory whom no line names, or of bob whose
// one line has expired, is not; on the enforcement API every call carries no
// principal, so every principal stop of the plane's tenant is held. Another
// tenant's stop is unheld on each, and an agent stop is judged by the
// configured agent on each. A token file plane whose file was not read
// cannot tell, so it holds those stops unread.
func TestAPrincipalStopIsUnheldOnlyWhereNoCallCarriesItsPrincipal(t *testing.T) {
	stop := func(id, tenant, scope, subject string) reaction.Entry {
		return reaction.Entry{Line: 2, Stop: reaction.Stop{EntryID: id, TenantID: tenant, ProjectID: "orders", Scope: scope,
			Subject: subject, RunID: "run-1", ExpiresAt: reachNow.Add(time.Hour)}}
	}
	entries := []reaction.Entry{
		stop("e-alice", "acme", reaction.ScopePrincipal, "alice"),
		stop("e-runner", "acme", reaction.ScopePrincipal, "agent-runner"),
		stop("e-mallory", "acme", reaction.ScopePrincipal, "mallory"),
		stop("e-bob", "acme", reaction.ScopePrincipal, "bob"),
		stop("e-elsewhere", "other", reaction.ScopePrincipal, "alice"),
		stop("e-agent", "acme", reaction.ScopeAgent, "orders-assistant"),
		stop("e-other-agent", "acme", reaction.ScopeAgent, "billing-assistant"),
	}
	ids := func(es []reaction.Entry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.EntryID)
		}
		return out
	}
	for plane, want := range map[string][]string{
		reachNone:           {"e-alice", "e-mallory", "e-bob", "e-elsewhere", "e-other-agent"},
		reachAuthenticating: {"e-runner", "e-mallory", "e-bob", "e-elsewhere", "e-other-agent"},
		reachEnforce:        {"e-elsewhere", "e-other-agent"},
	} {
		unheld, unread := unheldStops(nil, reachConfig(plane), reachAuth(t, plane), entries, reachNow)
		if got := ids(unheld); !slices.Equal(got, want) || len(unread) != 0 {
			t.Errorf("%s: unheld %v, unread %v; want %v and none", plane, got, ids(unread), want)
		}
	}
	unheld, unread := unheldStops(nil, reachConfig(reachAuthenticating), listenerauth.None(), entries, reachNow)
	if got, gotUnread := ids(unheld), ids(unread); !slices.Equal(got, []string{"e-runner", "e-elsewhere", "e-other-agent"}) ||
		!slices.Equal(gotUnread, []string{"e-alice", "e-mallory", "e-bob"}) {
		t.Errorf("a token file plane whose file was not read: unheld %v, unread %v", got, gotUnread)
	}
}

// TestAPrincipalPauseCoversTheCallsThatCarryItsPrincipal: without an
// authenticator a pause of the configured principal covers every call and
// one of another covers none; with a token file a pause of a principal an
// unexpired line names covers some calls, and one of the configured
// principal, of mallory or of bob covers none, with the reason; on the
// enforcement API a principal pause of anyone covers every call, with the
// reason. An agent pause is judged by the configured agent on each. A token
// file plane whose file was not read covers none, unread.
func TestAPrincipalPauseCoversTheCallsThatCarryItsPrincipal(t *testing.T) {
	entries := []pause.Entry{
		{ID: "p-alice", Scope: pause.Scope{Kind: pause.ScopePrincipal, ID: "alice"}},
		{ID: "p-runner", Scope: pause.Scope{Kind: pause.ScopePrincipal, ID: "agent-runner"}},
		{ID: "p-mallory", Scope: pause.Scope{Kind: pause.ScopePrincipal, ID: "mallory"}},
		{ID: "p-bob", Scope: pause.Scope{Kind: pause.ScopePrincipal, ID: "bob"}},
		{ID: "p-agent", Scope: pause.Scope{Kind: pause.ScopeAgent, ID: "orders-assistant"}},
	}
	unnamed := cover{coverNone, "no unexpired token line names it"}
	enforced := cover{coverAll, "the enforcement API authenticates no caller, so no call carries a principal"}
	for plane, want := range map[string]map[string]cover{
		reachNone: {"p-alice": {share: coverNone}, "p-runner": {share: coverAll}, "p-mallory": {share: coverNone}, "p-bob": {share: coverNone},
			"p-agent": {share: coverAll}},
		reachAuthenticating: {"p-alice": {share: coverSome}, "p-runner": {coverNone, "listener.principal.id, which no authenticated call carries"},
			"p-mallory": unnamed, "p-bob": unnamed, "p-agent": {share: coverAll}},
		reachEnforce: {"p-alice": enforced, "p-runner": enforced, "p-mallory": enforced, "p-bob": enforced, "p-agent": {share: coverAll}},
	} {
		got := coverage(entries, reachConfig(plane), reachAuth(t, plane), nil, nil, reachNow)
		for id, w := range want {
			if got[id] != w {
				t.Errorf("%s: %s covers %+v, want %+v", plane, id, got[id], w)
			}
		}
	}
	got := coverage(entries, reachConfig(reachAuthenticating), listenerauth.None(), nil, nil, reachNow)
	if c := got["p-alice"]; c != (cover{coverNone, "the token file was not read"}) || !c.unread() {
		t.Errorf("a token file plane whose file was not read: p-alice covers %+v, unread %v", c, c.unread())
	}
}

// TestARuleStoppingAPrincipalSaysWhichCallsItsStopMatches: doctor's line for
// a rule that stops a principal names the calls of the principal its
// finding's run was for under a token file, every call on the enforcement
// API, and every run and runless call without an authenticator; a rule that
// stops an agent says the last on each.
func TestARuleStoppingAPrincipalSaysWhichCallsItsStopMatches(t *testing.T) {
	everyRun := "every run of this plane and calls with no run"
	for plane, want := range map[string]string{
		reachNone:           everyRun,
		reachAuthenticating: "the calls of the principal its finding's run was for, whom the listener authenticates by token",
		reachEnforce:        "every call of this plane, since the enforcement API authenticates no caller, so no call carries a principal",
	} {
		if got := ruleReach(reachConfig(plane), reaction.ScopePrincipal); got != want {
			t.Errorf("%s: a principal rule reaches %q, want %q", plane, got, want)
		}
		if got := ruleReach(reachConfig(plane), reaction.ScopeAgent); got != everyRun {
			t.Errorf("%s: an agent rule reaches %q, want %q", plane, got, everyRun)
		}
	}
}

// TestDoctorCallsAPrincipalsStopAndPauseUnknownWhereTheTokenFileWasNotRead:
// doctor, holding no authenticator for a token file plane, prints each
// principal stop and pause as unknown and makes neither check; with the
// token file read, the same entries are judged and printed as unheld and
// covering none.
func TestDoctorCallsAPrincipalsStopAndPauseUnknownWhereTheTokenFileWasNotRead(t *testing.T) {
	stops := []reaction.Entry{{Line: 2, Stop: reaction.Stop{EntryID: "e-mallory", TenantID: "acme", ProjectID: "orders",
		Scope: reaction.ScopePrincipal, Subject: "mallory", RunID: "run-1", ExpiresAt: reachNow.Add(time.Hour)}}}
	pauses := []pause.Entry{{ID: "p-mallory", Scope: pause.Scope{Kind: pause.ScopePrincipal, ID: "mallory"}}}
	for _, c := range []struct {
		name         string
		auth         listenerauth.Authenticator
		checked      bool
		unknown      int
		stop, paused string
	}{
		{"not read", nil, false, 1,
			"       stop of principal mallory: the token file was not read, so whether it is held is unknown\n",
			`       pause entry p-mallory names principal "mallory": the token file was not read, so whether it pauses a call is unknown` + "\n"},
		{"read", reachTokens(t), true, 0,
			"       stop of principal mallory: no unexpired token line names it, so the stop matches no call\n",
			`       pause entry p-mallory names principal "mallory": no unexpired token line names it, so it pauses no call this plane runs` + "\n"},
	} {
		var out strings.Builder
		d := &examination{cfg: reachConfig(reachAuthenticating), out: &out, listenerAuth: c.auth}
		checked := d.printStops(stops, reachNow)
		_, unknown := d.printCoverage(pauses, nil)
		if checked != c.checked || unknown != c.unknown || !strings.Contains(out.String(), c.stop) || !strings.Contains(out.String(), c.paused) {
			t.Errorf("%s: checked %v, %d unknown, want %v and %d:\n%s", c.name, checked, unknown, c.checked, c.unknown, out.String())
		}
	}
}
