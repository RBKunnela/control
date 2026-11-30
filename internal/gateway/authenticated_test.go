package gateway_test

import (
	"errors"
	"testing"

	"github.com/guardana/control/internal/gateway"
	"github.com/guardana/control/internal/reaction"
)

// authenticating is a plane whose listener authenticates each caller, as an
// MCP listener with a token file does.
func authenticating(c *gateway.Config) {
	caps := c.Adapter.Capabilities()
	caps.Authenticates, caps.BindEndUser = true, true
	c.Adapter = fakeAdapter{name: c.Adapter.Name(), caps: caps}
	c.ListenerPrincipal = gateway.SourceAuthenticated
}

// configuredAs is a plane whose listener's configured principal is id.
func configuredAs(id string) func(*gateway.Config) {
	return func(c *gateway.Config) { c.Listener.PrincipalID = id }
}

// callOf is a read requestID whose envelope names principal, under an opened
// run of principal named run, which the listener authenticated as
// authenticated; an empty authenticated is a call nobody authenticated.
func callOf(h *harness, requestID, principal, run, authenticated string) gateway.Disposition {
	r := opened(run, "root-1")
	r.Who.PrincipalID = principal
	a := under(admission(tool(readOf(requestID, principal)), []byte(`{}`)), r)
	a.Authenticated = authenticated
	return h.admitA(a)
}

// TestAPrincipalStopOfOneAuthenticatedUserLeavesAnotherRunning: on a plane
// that authenticates, a stop of alice blocks alice's call and leaves bob's
// running. On a plane whose configured principal is alice, the same stop
// blocks bob's call too, since every call there is the configured
// principal's.
func TestAPrincipalStopOfOneAuthenticatedUserLeavesAnotherRunning(t *testing.T) {
	l := newWideList(t, "tenant-1")
	l.stop(reaction.ScopePrincipal, "alice")
	h := widePlaneOver(t, l, authenticating)
	expectPlaneBlock(t, h, callOf(h, "alice-1", "alice", "run-a", "alice"), verdictDeny, codeSubjectStopped)
	expectExecuted(t, "bob's call", callOf(h, "bob-1", "bob", "run-b", "bob"))

	configured := widePlaneOver(t, l, configuredAs("alice"))
	expectPlaneBlock(t, configured, callOf(configured, "bob-2", "bob", "run-b", ""), verdictDeny, codeSubjectStopped)
	other := widePlaneOver(t, l, configuredAs("carol"))
	expectExecuted(t, "a call on a plane configured as carol", callOf(other, "bob-3", "bob", "run-b", ""))
}

// TestACallTheListenerDidNotAuthenticateReadsAnActivePrincipalStopAsUnknown:
// on a plane whose adapter authenticates, an admission that names no
// authenticated principal is INDETERMINATE STOP_STATE_UNAVAILABLE while a
// principal stop is active, though its envelope names the stopped principal
// or another; with the stop lifted, or with only an agent stop of another
// agent, it runs. The token file listener refuses such a request before any
// call, so this is the pipeline's own floor beneath that refusal.
func TestACallTheListenerDidNotAuthenticateReadsAnActivePrincipalStopAsUnknown(t *testing.T) {
	l := newWideList(t, "tenant-1")
	line := l.stop(reaction.ScopePrincipal, "alice")
	h := widePlaneOver(t, l, authenticating)
	for _, named := range []string{"alice", "bob"} {
		expectPlaneBlock(t, h, callOf(h, "unauthenticated-"+named, named, "run-a", ""), verdictIndeterminate, codeStopStateUnavailable)
	}
	l.lift(reaction.ScopePrincipal, "alice", line)
	h = widePlaneOver(t, l, authenticating)
	expectExecuted(t, "an unauthenticated call after the lift", callOf(h, "after-lift", "alice", "run-a", ""))

	agents := newWideList(t, "tenant-1")
	agents.stop(reaction.ScopeAgent, "agent-9")
	h = widePlaneOver(t, agents, authenticating)
	expectExecuted(t, "an unauthenticated call under another agent's stop", callOf(h, "agent-stop", "alice", "run-a", ""))
}

// TestAnAuthenticatedPrincipalIsWhatAPrincipalPauseMatches: on a plane that
// authenticates, a pause of alice pauses alice's call and not bob's, and a
// call nobody authenticated, whatever its envelope names; on a configured
// plane the envelope's principal, which its listener sets, is matched as
// before.
func TestAnAuthenticatedPrincipalIsWhatAPrincipalPauseMatches(t *testing.T) {
	h := build(t, modeEnforce, snapshot(t, allowReads), withRuns(newRuns("root-1")), authenticating)
	h.pause.set(paused(t, `{"kind":"principal","id":"alice"}`))
	expectPlaneBlock(t, h, callOf(h, "alice-1", "alice", "run-a", "alice"), verdictDeny, codePaused)
	expectExecuted(t, "bob's call", callOf(h, "bob-1", "bob", "run-b", "bob"))
	expectPlaneBlock(t, h, callOf(h, "nobody-1", "bob", "run-b", ""), verdictDeny, codePaused)

	configured := build(t, modeEnforce, snapshot(t, allowReads), withRuns(newRuns("root-1")))
	configured.pause.set(paused(t, `{"kind":"principal","id":"alice"}`))
	expectPlaneBlock(t, configured, callOf(configured, "alice-2", "alice", "run-a", ""), verdictDeny, codePaused)
	expectExecuted(t, "bob's call on a configured plane", callOf(configured, "bob-2", "bob", "run-b", ""))
}

// The adapters a principal source is judged over: one that neither
// authenticates nor says it names no caller, one that authenticates, one
// whose calls carry no caller the plane can name, and one that says both.
const (
	adapterPlain   = "plain"
	adapterAuthn   = "authenticating"
	adapterUnnamed = "naming no caller"
	adapterBoth    = "both"
)

// withAdapter gives c's adapter the capabilities of kind.
func withAdapter(c *gateway.Config, kind string) {
	caps := c.Adapter.Capabilities()
	caps.Authenticates = kind == adapterAuthn || kind == adapterBoth
	caps.BindEndUser = caps.Authenticates
	caps.UnnamedCaller = kind == adapterUnnamed || kind == adapterBoth
	c.Adapter = fakeAdapter{name: c.Adapter.Name(), caps: caps}
}

// TestThePrincipalSourceIsRefusedUnlessItIsTheAdapters: the zero source and
// one this build lacks refuse the pipeline, and so does a source the
// adapter contradicts, and every source over an adapter that says it both
// authenticates and names no caller; each source over its own adapter builds.
func TestThePrincipalSourceIsRefusedUnlessItIsTheAdapters(t *testing.T) {
	for name, c := range map[string]struct {
		source  gateway.PrincipalSource
		adapter string
		want    error
	}{
		"unset":                                                {gateway.SourceUnset, adapterPlain, gateway.ErrPrincipalSource},
		"unset over an authenticating listener":                {gateway.SourceUnset, adapterAuthn, gateway.ErrPrincipalSource},
		"unset over an adapter naming no caller":               {gateway.SourceUnset, adapterUnnamed, gateway.ErrPrincipalSource},
		"a source this build lacks":                            {gateway.SourceUnauthenticated + 1, adapterPlain, gateway.ErrPrincipalSource},
		"unauthenticated over an authenticating listener":      {gateway.SourceUnauthenticated, adapterAuthn, gateway.ErrPrincipalSource},
		"unauthenticated over an adapter that names no caller": {gateway.SourceUnauthenticated, adapterUnnamed, nil},
		"unauthenticated over a plain adapter":                 {gateway.SourceUnauthenticated, adapterPlain, gateway.ErrPrincipalSource},
		"configured over an authenticating listener":           {gateway.SourceConfigured, adapterAuthn, gateway.ErrPrincipalSource},
		"configured over an adapter naming no caller":          {gateway.SourceConfigured, adapterUnnamed, gateway.ErrPrincipalSource},
		"configured": {gateway.SourceConfigured, adapterPlain, nil},
		"authenticated over a listener that authenticates nobody": {gateway.SourceAuthenticated, adapterPlain, gateway.ErrPrincipalSource},
		"authenticated over an adapter naming no caller":          {gateway.SourceAuthenticated, adapterUnnamed, gateway.ErrPrincipalSource},
		"authenticated":                               {gateway.SourceAuthenticated, adapterAuthn, nil},
		"configured over an adapter saying both":      {gateway.SourceConfigured, adapterBoth, gateway.ErrPrincipalSource},
		"authenticated over an adapter saying both":   {gateway.SourceAuthenticated, adapterBoth, gateway.ErrPrincipalSource},
		"unauthenticated over an adapter saying both": {gateway.SourceUnauthenticated, adapterBoth, gateway.ErrPrincipalSource},
	} {
		cfg := validConfig(t)
		cfg.ListenerPrincipal = c.source
		withAdapter(&cfg, c.adapter)
		if _, err := gateway.New(cfg); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: New = %v, want %v", name, err, c.want)
		}
	}
}

// unauthenticated is a plane whose adapter's calls carry no caller the plane
// can name, as the enforcement API's do.
func unauthenticated(c *gateway.Config) {
	withAdapter(c, adapterUnnamed)
	c.ListenerPrincipal = gateway.SourceUnauthenticated
}

// TestAChannelThatAuthenticatesNobodyReadsEveryActivePrincipalStopAsUnknown:
// under SourceUnauthenticated no call carries a principal, so while a
// principal stop of the plane's tenant is active every call is INDETERMINATE
// STOP_STATE_UNAVAILABLE, whether the stop names the configured principal,
// the one the envelope names or another, and a principal pause of anyone
// pauses every call. With no stop and no pause the call runs, and an agent
// stop of another agent leaves it running. On a configured plane the same
// stop of another principal leaves the call running.
func TestAChannelThatAuthenticatesNobodyReadsEveryActivePrincipalStopAsUnknown(t *testing.T) {
	for _, stopped := range []string{"carol", "alice", "admin-1"} {
		l := newWideList(t, "tenant-1")
		l.stop(reaction.ScopePrincipal, stopped)
		h := widePlaneOver(t, l, unauthenticated, configuredAs("carol"))
		expectPlaneBlock(t, h, callOf(h, "stop-"+stopped, "alice", "run-a", ""), verdictIndeterminate, codeStopStateUnavailable)
	}
	others := newWideList(t, "tenant-1")
	others.stop(reaction.ScopePrincipal, "admin-1")
	configured := widePlaneOver(t, others, configuredAs("carol"))
	expectExecuted(t, "a configured plane's call under another principal's stop", callOf(configured, "configured-1", "alice", "run-a", ""))

	h := widePlaneOver(t, newWideList(t, "tenant-1"), unauthenticated, configuredAs("carol"))
	expectExecuted(t, "a call under no stop", callOf(h, "no-stop", "alice", "run-a", ""))
	agents := newWideList(t, "tenant-1")
	agents.stop(reaction.ScopeAgent, "agent-9")
	h = widePlaneOver(t, agents, unauthenticated, configuredAs("carol"))
	expectExecuted(t, "a call under another agent's stop", callOf(h, "agent-stop", "alice", "run-a", ""))

	ph := build(t, modeEnforce, snapshot(t, allowReads), withRuns(newRuns("root-1")), unauthenticated)
	expectExecuted(t, "a call under no pause", callOf(ph, "clear-1", "alice", "run-a", ""))
	ph.pause.set(paused(t, `{"kind":"principal","id":"admin-1"}`))
	expectPlaneBlock(t, ph, callOf(ph, "paused-1", "alice", "run-a", ""), verdictDeny, codePaused)
}
