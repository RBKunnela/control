package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/reaction"
)

// TestOnlyAnActiveStopOfTheConfiguredPrincipalLapsesUnderATokenFile: of the
// listener tenant's stops, only an active principal stop naming
// listener.principal.id is refused under token_file; another principal, an
// agent stop with the same subject, another tenant, an expired stop and the
// none kind are each the control that leaves it standing.
func TestOnlyAnActiveStopOfTheConfiguredPrincipalLapsesUnderATokenFile(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	entry := func(tenant, scope, subject string, expires time.Time) reaction.Entry {
		return reaction.Entry{Line: 2, Stop: reaction.Stop{EntryID: "e-1", TenantID: tenant, ProjectID: "orders", Scope: scope,
			Subject: subject, RunID: "run-1", ExpiresAt: expires}}
	}
	config := func(kind string) *gatewayconfig.Config {
		cfg := &gatewayconfig.Config{TenantID: "acme"}
		cfg.Listener.PrincipalID, cfg.Listener.AuthenticatorKind = "agent-runner", kind
		return cfg
	}
	later := now.Add(time.Hour)
	cases := []struct {
		name    string
		kind    string
		e       reaction.Entry
		refused bool
	}{
		{"a stop of the configured principal", "token_file", entry("acme", reaction.ScopePrincipal, "agent-runner", later), true},
		{"a stop of another principal", "token_file", entry("acme", reaction.ScopePrincipal, "admin-1", later), false},
		{"an agent stop of the same name", "token_file", entry("acme", reaction.ScopeAgent, "agent-runner", later), false},
		{"another tenant's stop", "token_file", entry("other", reaction.ScopePrincipal, "agent-runner", later), false},
		{"an expired stop", "token_file", entry("acme", reaction.ScopePrincipal, "agent-runner", now), false},
		{"no authenticator", "none", entry("acme", reaction.ScopePrincipal, "agent-runner", later), false},
	}
	for _, c := range cases {
		err := listenerStopsLapse(config(c.kind), []reaction.Entry{c.e}, now)
		if c.refused != (err != nil) {
			t.Errorf("%s: %v, want refused %v", c.name, err, c.refused)
		}
		if err != nil && (!strings.Contains(err.Error(), "stop e-1 names principal agent-runner") ||
			!strings.Contains(err.Error(), "stops lift --principal agent-runner")) {
			t.Errorf("%s: %v does not name the stop and its lift", c.name, err)
		}
	}
}

// TestBearerTokenTakesOneBearerHeaderOnly: a token is read from exactly one
// Authorization header of the bearer scheme, in any case; two headers, none,
// another scheme, an empty token or one with a space read as no token.
func TestBearerTokenTakesOneBearerHeaderOnly(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"one bearer header", []string{"Bearer tok"}, "tok"},
		{"the scheme in lower case", []string{"bearer tok"}, "tok"},
		{"two headers", []string{"Bearer tok", "Bearer tok"}, ""},
		{"none", nil, ""},
		{"a basic credential", []string{"Basic tok"}, ""},
		{"an empty token", []string{"Bearer "}, ""},
		{"no token", []string{"Bearer"}, ""},
		{"a token with a space", []string{"Bearer to k"}, ""},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.values {
			h.Add("Authorization", v)
		}
		if got := bearerToken(h); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
