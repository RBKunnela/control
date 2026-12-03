//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/reaction/stopwrite"
	"github.com/guardana/control/internal/runs"
)

const (
	aliceToken = "alice-listener-token"
	bobToken   = "bob-listener-token"
)

// tokenLine is a token file line naming principal by token's digest, expiring
// at expires.
func tokenLine(principal, token string, expires time.Time) string {
	return principal + " sha256:" + tokenDigest(token) + " " + expires.UTC().Format("2006-01-02T15:04:05Z") + "\n"
}

// tokenDigest is the hex digest a token file line holds for token.
func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// withTokenFile writes the tree's token file and sets the listener's
// authenticator to it through the environment.
func (tr tree) withTokenFile(t *testing.T, perm os.FileMode) {
	t.Helper()
	tr.writeTokenFile(t, perm)
	setEnv(t, "listener.authenticator.kind", "token_file")
	setEnv(t, "listener.authenticator.token_file", "listener.tokens")
}

// writeTokenFile writes, in the tree, a token file of mode perm naming alice
// for an hour and bob, whose token expired an hour ago.
func (tr tree) writeTokenFile(t *testing.T, perm os.FileMode) {
	t.Helper()
	now := time.Now()
	doc := "listener-tokens/v1alpha1\n" + tokenLine("alice", aliceToken, now.Add(time.Hour)) + tokenLine("bob", bobToken, now.Add(-time.Hour))
	path := filepath.Join(tr.dir, "listener.tokens")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

// bearerTransport sets the bearer token on each request it sends.
type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// servedTokenPlane is the plane of a tree setup gave its authenticator and
// whatever else it needs, its listener served, and the count of calls its
// upstream answered.
func servedTokenPlane(t *testing.T, setup func(tree)) (*plane, string, *atomic.Int64) {
	t.Helper()
	var reached atomic.Int64
	up := httptest.NewServer(upstreamOver(true, func(context.Context, *sdk.CallToolRequest) { reached.Add(1) }))
	t.Cleanup(up.Close)
	tr := newTree(t)
	setEnv(t, "upstreams.0.endpoint", up.URL)
	setup(tr)
	p := tr.plane(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := p.startUpstreams(ctx); err != nil {
		t.Fatalf("connecting the upstream: %v", err)
	}
	h, err := p.adapter.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return p, ts.URL, &reached
}

// TestATokenFileListenerRefusesEveryRequestWithoutAValidBearerToken: no
// header, a token the file does not hold, an expired one, two headers and a
// basic credential each get 401 and reach no upstream; the control, alice's
// token, reaches it once, and the health answer counts the five refusals and
// the two principals, naming no token.
func TestATokenFileListenerRefusesEveryRequestWithoutAValidBearerToken(t *testing.T) {
	p, url, reached := servedTokenPlane(t, func(tr tree) { tr.withTokenFile(t, 0o600) })
	for _, c := range []struct {
		name    string
		headers []string
	}{
		{"no header", nil},
		{"an unknown token", []string{"Bearer not-a-listener-token"}},
		{"an expired token", []string{"Bearer " + bobToken}},
		{"two headers", []string{"Bearer " + aliceToken, "Bearer " + aliceToken}},
		{"a basic credential", []string{"Basic " + aliceToken}},
	} {
		if status, challenge := postToolCall(t, url, c.headers); status != http.StatusUnauthorized || challenge != "Bearer" {
			t.Errorf("%s: answered %d, WWW-Authenticate %q; want 401 and Bearer", c.name, status, challenge)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("refused requests reached the upstream %d time(s)", n)
	}
	callAsAlice(t, url)
	if n := reached.Load(); n != 1 {
		t.Errorf("alice's call reached the upstream %d time(s), want once", n)
	}
	_, body := p.healthAt(time.Now())
	listener, _ := body["listener"].(map[string]any)
	if listener["authenticator"] != "token_file" || listener["principals"] != float64(2) || listener["refused"] != float64(5) {
		t.Errorf("the health answer's listener is %v, want token_file, 2 principals and 5 refused", listener)
	}
	if raw, err := json.Marshal(body); err != nil || strings.Contains(string(raw), tokenDigest(aliceToken)) || strings.Contains(string(raw), aliceToken) {
		t.Errorf("the health answer names alice's token or its digest (%v): %s", err, raw)
	}
}

// postToolCall posts one tools/call to url with each of headers as an
// Authorization header, and returns the status and the challenge it answered.
func postToolCall(t *testing.T, url string, headers []string) (int, string) {
	t.Helper()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_order","arguments":{"id":"1"}}}`
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(call))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for _, h := range headers {
		req.Header.Add("Authorization", h)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
}

// callAsAlice connects to url with alice's token and calls read_order once.
func callAsAlice(t *testing.T, url string) {
	t.Helper()
	client := sdk.NewClient(&sdk.Implementation{Name: "agent-a", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{Transport: bearerTransport{aliceToken}}},
		&sdk.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatalf("connecting with alice's token: %v", err)
	}
	defer func() { _ = cs.Close() }()
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "read_order", Arguments: map[string]any{"id": "1"}}); err != nil {
		t.Fatalf("alice's call: %v", err)
	}
}

// TestATokenFileOthersMayReadRefusesTheStartAndFailsDoctor: a token file
// its group may read refuses the build and fails doctor's line, naming the
// key; the control, mode 0600, builds and doctor names the principals.
func TestATokenFileOthersMayReadRefusesTheStartAndFailsDoctor(t *testing.T) {
	tr := newTree(t)
	tr.withTokenFile(t, 0o640)
	if _, err := build(tr.load(t), slog.New(slog.DiscardHandler), time.Now(), roleServe, ""); err == nil ||
		!strings.Contains(err.Error(), "listener.authenticator.token_file: ") {
		t.Fatalf("build over a group-readable token file = %v", err)
	}
	_, out, _, line := doctorRun(t, tr, "fail    listener.authenticator")
	if !strings.Contains(line, "listener.authenticator.token_file: ") || !strings.HasSuffix(line, "run refuses to start on it") {
		t.Errorf("doctor over a group-readable token file says %q:\n%s", line, out)
	}
	if err := os.Chmod(filepath.Join(tr.dir, "listener.tokens"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = tr.plane(t)
	_, out, _, line = doctorRun(t, tr, "ok      listener.authenticator")
	if !strings.Contains(line, "names 2 principal(s), read at start only") || strings.Contains(out, tokenDigest(aliceToken)) ||
		strings.Contains(out, aliceToken) {
		t.Errorf("doctor over a 0600 token file says %q:\n%s", line, out)
	}
}

// withPrincipalStop gives the tree a runs directory and what
// writePrincipalStop lays out, and sets their keys.
func (tr tree) withPrincipalStop(t *testing.T, principal string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(tr.dir, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	admin, err := runs.InitAdmin(t.Context(), filepath.Join(tr.dir, "runs"))
	if err == nil {
		err = admin.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	setEnv(t, "runs.dir", "runs")
	writePrincipalStop(t, tr.dir, principal)
}

// writePrincipalStop lays out, in dir, a v1alpha4 route whose
// REPEATED_DENIAL stops the principal for an hour, and a stop list holding
// one active stop of principal, and sets their keys.
func writePrincipalStop(t *testing.T, dir, principal string) {
	t.Helper()
	lift := base64.StdEncoding.EncodeToString(liftSigningKey().Public().(ed25519.PublicKey))
	doc := `{"kind":"reaction-route/v1alpha4","route_id":"` + fixtureRouteID + `","serial":1,"tenant_id":"` + runsTenant +
		`","project_id":"` + runsProject + `","lift_public_key":"` + lift + `","rules":[{"procedure_id":"refund","version":"3",` +
		`"digest":"` + fixtureProcedure + `","rule_id":"REPEATED_DENIAL","rule_version":"2","scope":"principal","expires_seconds":3600}]}`
	route := readRouteDocument(t, doc)
	writeRouteFile(t, dir, route, routeSigningKey(), routeSigningKey().Public().(ed25519.PublicKey))
	if err := policystate.InitRoute(t.Context(), filepath.Join(dir, "routefloor"), fixtureRouteID); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "stops"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := stopwrite.Init(t.Context(), filepath.Join(dir, "stops"), route, time.Now()); err != nil {
		t.Fatal(err)
	}
	stopAt := func(now time.Time) (reaction.Stop, error) {
		created := now.UTC().Truncate(time.Second)
		return reaction.Stop{EntryID: reaction.EntryID(fixtureFinding), TenantID: runsTenant, ProjectID: runsProject,
			Scope: reaction.ScopePrincipal, Subject: principal, RunID: "run-1", FindingID: fixtureFinding,
			ProcedureID: "refund", ProcedureVersion: "3", ProcedureDigest: fixtureProcedure, RuleID: "REPEATED_DENIAL",
			RuleVersion: "2", CreatedAt: created, ExpiresAt: created.Add(time.Hour)}, nil
	}
	if _, _, covered, err := stopwrite.AppendFinding(t.Context(), filepath.Join(dir, "stops"), route, time.Now, stopAt); err != nil || covered {
		t.Fatalf("appending the stop of %s: covered %v, %v", principal, covered, err)
	}
	// The planes these tests build never run the stop list's poller, so the read
	// made at build has to answer for the whole test: it does for three intervals.
	for key, value := range map[string]string{"reaction.route": "route.json", "reaction.public_key": "route.pub",
		"reaction.floor_dir": "routefloor", "reaction.stops": "stops", "reaction.poll_interval": "1m"} {
		setEnv(t, key, value)
	}
}

// TestAPrincipalStopOfTheConfiguredPrincipalRefusesATokenFileStart: a stop
// written while every call was listener.principal.id's would match no
// authenticated caller, so a token file plane refuses to start on it and
// doctor fails, both naming the stop and how to lift it. The controls: the
// same tree with no authenticator builds, and a token file plane over a stop
// of another principal builds.
func TestAPrincipalStopOfTheConfiguredPrincipalRefusesATokenFileStart(t *testing.T) {
	want := "names principal agent-runner, listener.principal.id, which an authenticated listener's calls no longer carry"
	t.Run("the configured principal", func(t *testing.T) {
		tr := newTree(t)
		tr.withPrincipalStop(t, "agent-runner")
		p, err := build(tr.load(t), slog.New(slog.DiscardHandler), time.Now(), roleServe, "")
		if err != nil {
			t.Fatalf("the control, no authenticator, = %v", err)
		}
		if err := p.close(); err != nil {
			t.Fatal(err)
		}
		tr.withTokenFile(t, 0o600)
		if _, err := build(tr.load(t), slog.New(slog.DiscardHandler), time.Now(), roleServe, ""); err == nil ||
			!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "stops lift --principal agent-runner") {
			t.Fatalf("build of a token file plane over a stop of agent-runner = %v", err)
		}
		if status, out, _, line := doctorRun(t, tr, "fail    reaction"); status != exitFail || !strings.Contains(line, want) {
			t.Errorf("doctor over the same tree = %d, reaction line %q:\n%s", status, line, out)
		}
	})
	t.Run("another principal", func(t *testing.T) {
		tr := newTree(t)
		tr.withPrincipalStop(t, "alice")
		tr.withTokenFile(t, 0o600)
		_ = tr.plane(t)
	})
}
