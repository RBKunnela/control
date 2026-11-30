package mcp_test

import (
	"net/http"
	"slices"
	"sync"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/guardana/control/adapters/mcp"
	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/gateway"
)

// TestAListenerWithoutAnAuthenticatorMarksNoCallAuthenticated: the
// configured principal is the envelope's, and no admission names an
// authenticated principal, so a plane over it matches the configured one.
func TestAListenerWithoutAnAuthenticatorMarksNoCallAuthenticated(t *testing.T) {
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			r := newRig(t, k.kind, rigOptions{})
			if _, err := callTool(t, r.connect(t, "agent-a"), "read_file", map[string]any{"path": "/x"}); err != nil {
				t.Fatal(err)
			}
			adm := r.pipe.admitted()
			if len(adm) != 1 {
				t.Fatalf("%d admissions", len(adm))
			}
			if adm[0].a.Authenticated != "" || adm[0].a.Envelope.GetPrincipal().GetId() == "" {
				t.Errorf("authenticated %q, principal %v", adm[0].a.Authenticated, adm[0].a.Envelope.GetPrincipal())
			}
		})
	}
}

// TestAnAuthenticatingListenerMarksEveryReadAuthenticated: on a listener
// with an authenticator, a resource read and a prompt get each reach the
// pipeline marked with the principal its token named, alice's as alice's
// and bob's as bob's.
func TestAnAuthenticatingListenerMarksEveryReadAuthenticated(t *testing.T) {
	r := newRig(t, mcp.KindStatelessHTTP, rigOptions{auth: bearer()})
	bob := connectHTTP(t, r.url, "agent-a", r.version, http.Header{"Authorization": {"Bearer bob-token"}})
	if _, err := r.connect(t, "agent-a").ReadResource(ctxT(t), &sdk.ReadResourceParams{URI: "file:///r"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.GetPrompt(ctxT(t), &sdk.GetPromptParams{Name: "p"}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range r.pipe.admitted() {
		got = append(got, a.a.Authenticated)
	}
	if want := []string{"alice", "bob"}; !slices.Equal(got, want) {
		t.Errorf("the reads are marked authenticated as %q, want %q", got, want)
	}
}

// TestAnAuthenticatingListenerPreviewsAListingForTheAuthenticatedPrincipal:
// on a listener with an authenticator, every preview a listing asks for
// names the principal whose token listed, never none.
func TestAnAuthenticatingListenerPreviewsAListingForTheAuthenticatedPrincipal(t *testing.T) {
	r := newRig(t, mcp.KindStatelessHTTP, rigOptions{auth: bearer(), shaping: mcp.ShapeHide})
	var (
		mu   sync.Mutex
		seen []string
	)
	r.pipe.preview = func(a gateway.Admission) gateway.Previewed {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, a.Authenticated)
		return gateway.Previewed{Decision: decision(controlv1.Verdict_VERDICT_ALLOW), Listing: gateway.ListingDecided}
	}
	bob := connectHTTP(t, r.url, "agent-a", r.version, http.Header{"Authorization": {"Bearer bob-token"}})
	if _, err := bob.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || slices.ContainsFunc(seen, func(s string) bool { return s != "bob" }) {
		t.Errorf("bob's listing previewed as %q, want bob for each", seen)
	}
}
