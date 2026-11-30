//go:build unix

package main

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	adaptermcp "github.com/guardana/control/adapters/mcp"
	"github.com/guardana/control/internal/gatewayconfig"
	"github.com/guardana/control/internal/runs"
)

// codeSubjectStopped is the plane's code for a call an agent or principal
// stop names.
const codeSubjectStopped = "AGENT_OR_PRINCIPAL_STOPPED"

// withBothTokens writes, in the tree, a token file naming alice and bob for
// an hour each, and sets the listener's authenticator to it.
func (tr tree) withBothTokens(t *testing.T) {
	t.Helper()
	later := time.Now().Add(time.Hour)
	doc := "listener-tokens/v1alpha1\n" + tokenLine("alice", aliceToken, later) + tokenLine("bob", bobToken, later)
	if err := os.WriteFile(filepath.Join(tr.dir, "listener.tokens"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	setEnv(t, "listener.authenticator.kind", "token_file")
	setEnv(t, "listener.authenticator.token_file", "listener.tokens")
}

// callerTransport sets a bearer token and, where run is set, a run token on
// each request it sends.
type callerTransport struct{ bearer, run string }

func (c callerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+c.bearer)
	if c.run != "" {
		r.Header.Set(adaptermcp.RunTokenHeader, c.run)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// callAs connects to url as caller, calls read_order once and returns what
// it answered.
func callAs(t *testing.T, url string, caller callerTransport) *sdk.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "agent-a", Version: "0"}, nil).Connect(ctx,
		&sdk.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: caller}},
		&sdk.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatalf("connecting with %s's token: %v", caller.bearer, err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "read_order", Arguments: map[string]any{"id": "1"}})
	if err != nil {
		t.Fatalf("the call with %s's token: %v", caller.bearer, err)
	}
	return res
}

// reasonCodes is the plane's reason codes on res.
func reasonCodes(res *sdk.CallToolResult) []any {
	codes, _ := planeFields(res.Meta)["reason_codes"].([]any)
	return codes
}

// openRunFor opens, in the runs directory dir, a run of an hour for principal
// under the rest of cfg's listener identity, and returns its token.
func openRunFor(t *testing.T, dir string, cfg *gatewayconfig.Config, principal string) string {
	t.Helper()
	admin, err := runs.OpenAdmin(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	_, token, err := admin.Open(t.Context(), runs.OpenRequest{
		Who: runs.Identity{ProjectID: cfg.ProjectID, TenantID: cfg.ListenerTenant(), PrincipalType: cfg.Listener.PrincipalType,
			PrincipalID: principal, AgentID: cfg.Listener.AgentID},
		TTL: time.Hour, Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("opening a run of %s: %v", principal, err)
	}
	return token
}

// coverageOf is the pause coverage and its causes p's health answer gives at
// the last read of its pause file.
func coverageOf(t *testing.T, p *plane) (covers, causes map[string]any) {
	t.Helper()
	_, body := p.healthAt(p.poller.Current().ReadAt())
	member := pauseMember(t, body)
	covers, _ = member["coverage"].(map[string]any)
	causes, _ = member["coverage_causes"].(map[string]any)
	return covers, causes
}

// TestAPrincipalPauseOfTheConfiguredPrincipalRefusesATokenFileStart: a
// pause of listener.principal.id would pause no authenticated call, so a
// token file plane refuses to start on it and doctor fails, both naming the
// entry, the command that removes it and the switch back to none. The
// controls: the same tree with no authenticator builds, its entry covering
// every call, and a token file plane over a pause of another principal
// builds, that entry covering some calls.
func TestAPrincipalPauseOfTheConfiguredPrincipalRefusesATokenFileStart(t *testing.T) {
	want := "pause entry p-1 names principal agent-runner, listener.principal.id, which an authenticated listener's calls do not carry"
	t.Run("the configured principal", func(t *testing.T) {
		tr := newTree(t)
		tr.withPauseFile(t, pauseDocument(pauseEntry("p-1", scopeOurUser)), time.Second)
		p, err := build(tr.load(t), slog.New(slog.DiscardHandler), time.Now(), roleServe, "")
		if err != nil {
			t.Fatalf("the control, no authenticator, = %v", err)
		}
		if covers, _ := coverageOf(t, p); !maps.Equal(covers, map[string]any{"p-1": "all"}) {
			t.Errorf("with no authenticator the entry covers %v, want all", covers)
		}
		if err := p.close(); err != nil {
			t.Fatal(err)
		}
		tr.withTokenFile(t, 0o600)
		p, err = build(tr.load(t), slog.New(slog.DiscardHandler), time.Now(), roleServe, "")
		if err == nil {
			covers, _ := coverageOf(t, p)
			_ = p.close()
			t.Fatalf("a token file plane over a pause of agent-runner built, its health answer saying coverage %v", covers)
		}
		for _, part := range []string{want, "pause remove <tree>/pause/pause.json p-1", "set listener.authenticator.kind to none"} {
			if !strings.Contains(tr.output(err.Error()), part) {
				t.Errorf("the refusal %q does not say %q", err, part)
			}
		}
		if status, out, _, line := doctorRun(t, tr, "fail    pause"); status != exitFail || !strings.Contains(line, want) ||
			!strings.HasSuffix(line, "; run refuses to start on it") {
			t.Errorf("doctor over the same tree = %d, pause line %q:\n%s", status, line, out)
		}
	})
	t.Run("another principal", func(t *testing.T) {
		tr := newTree(t)
		tr.withPauseFile(t, pauseDocument(pauseEntry("p-2", `{"kind":"principal","id":"alice"}`)), time.Second)
		tr.withTokenFile(t, 0o600)
		if _, out, _, line := doctorRun(t, tr, "ok      pause"); !strings.Contains(line, "0 covering all of this plane's calls, 1 some, 0 none") {
			t.Errorf("doctor over a pause of another principal: pause line %q:\n%s", line, out)
		}
		if covers, _ := coverageOf(t, tr.plane(t)); !maps.Equal(covers, map[string]any{"p-2": "some"}) {
			t.Errorf("a pause of another principal covers %v, want some", covers)
		}
	})
}

// TestUnderATokenFileAPrincipalPauseCoversOnlyItsPrincipalsCalls: on a
// serving token file plane a pause of alice pauses alice's call before it
// reaches the upstream and covers some calls; a pause of
// listener.principal.id written while it serves pauses no authenticated
// call, so alice's call runs and the health answer says the entry covers
// none, and why.
func TestUnderATokenFileAPrincipalPauseCoversOnlyItsPrincipalsCalls(t *testing.T) {
	var path string
	p, url, reached := servedTokenPlane(t, func(tr tree) {
		path = tr.withPauseFile(t, pauseClear, time.Second)
		tr.withTokenFile(t, 0o600)
	})
	writePauseFile(t, path, pauseDocument(pauseEntry("p-alice", `{"kind":"principal","id":"alice"}`)))
	p.poller.Poll()
	if res := callAs(t, url, callerTransport{bearer: aliceToken}); !res.IsError || !slices.Equal(reasonCodes(res), []any{"PAUSED"}) {
		t.Errorf("alice's call under a pause of alice: isError %v, codes %v", res.IsError, reasonCodes(res))
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("alice's paused call reached the upstream %d time(s)", n)
	}
	if covers, _ := coverageOf(t, p); !maps.Equal(covers, map[string]any{"p-alice": "some"}) {
		t.Errorf("a pause of alice covers %v, want some", covers)
	}

	writePauseFile(t, path, pauseDocument(pauseEntry("p-1", scopeOurUser)))
	p.poller.Poll()
	if res := callAs(t, url, callerTransport{bearer: aliceToken}); res.IsError {
		t.Errorf("alice's call under a pause of agent-runner was refused: %v", reasonCodes(res))
	}
	if n := reached.Load(); n != 1 {
		t.Errorf("alice's call reached the upstream %d time(s), want once", n)
	}
	covers, causes := coverageOf(t, p)
	if !maps.Equal(covers, map[string]any{"p-1": "none"}) ||
		!maps.Equal(causes, map[string]any{"p-1": "listener.principal.id, which no authenticated call carries"}) {
		t.Errorf("a pause of agent-runner covers %v with causes %v, want none and why", covers, causes)
	}
}

// TestAStopOfAliceBlocksAlicesCallAndNotBobsThroughTheListener: through the
// MCP HTTP listener with a token file, a principal stop of alice blocks
// alice's call AGENT_OR_PRINCIPAL_STOPPED before it reaches the upstream, and bob's
// call, under a run of his own, runs.
func TestAStopOfAliceBlocksAlicesCallAndNotBobsThroughTheListener(t *testing.T) {
	var dir string
	p, url, reached := servedTokenPlane(t, func(tr tree) {
		tr.withPrincipalStop(t, "alice")
		tr.withBothTokens(t)
		dir = filepath.Join(tr.dir, "runs")
	})
	alice := callerTransport{aliceToken, openRunFor(t, dir, p.cfg, "alice")}
	bob := callerTransport{bobToken, openRunFor(t, dir, p.cfg, "bob")}
	if res := callAs(t, url, alice); !res.IsError || !slices.Contains(reasonCodes(res), any(codeSubjectStopped)) {
		t.Errorf("alice's call under a stop of alice: isError %v, codes %v", res.IsError, reasonCodes(res))
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("alice's stopped call reached the upstream %d time(s)", n)
	}
	if res := callAs(t, url, bob); res.IsError {
		t.Errorf("bob's call under a stop of alice was refused: %v", reasonCodes(res))
	}
	if n := reached.Load(); n != 1 {
		t.Errorf("bob's call reached the upstream %d time(s), want once", n)
	}
}

// TestATokenFilePlaneReportsAStopOfAnAuthenticatedPrincipalAsHeld: under a
// token file a stop of alice matches alice's calls, so the health answer
// holds it and doctor says whose calls it matches, never that it matches
// none.
func TestATokenFilePlaneReportsAStopOfAnAuthenticatedPrincipalAsHeld(t *testing.T) {
	tr := newTree(t)
	tr.withPrincipalStop(t, "alice")
	tr.withTokenFile(t, 0o600)
	_, out, _, line := doctorRun(t, tr, "ok      reaction")
	if line == "" || strings.Contains(out, "so the stop matches no call") ||
		!strings.Contains(out, "       stop of principal alice: matches the calls of principal alice, whom the listener authenticates by token\n") {
		t.Errorf("doctor over a stop of alice, reaction line %q:\n%s", line, out)
	}
	p := tr.plane(t)
	_, body := p.healthAt(time.Now())
	stops, _ := body["stops"].(map[string]any)
	if unheld, _ := stops["unheld_entries"].([]any); len(unheld) != 0 || stops["active"] != float64(1) {
		t.Errorf("the health answer holds %v active, %v unheld; want 1 and none", stops["active"], stops["unheld_entries"])
	}
}
