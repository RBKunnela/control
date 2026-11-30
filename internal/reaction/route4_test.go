package reaction_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/reaction"
)

// The tenant and project every v1alpha4 test route names, and the agent and
// principal its stops name.
const (
	r4Tenant    = "acme"
	r4Project   = "orders"
	r4Agent     = "agent-7"
	r4Principal = "user-7"
	r4List      = "list-4"
)

// rule4 is one rule of a v1alpha4 route for the refund procedure, of scope,
// with expires_seconds when seconds is above zero.
func rule4(t testing.TB, procedure, rule, version, scope string, seconds int) string {
	s := `{"procedure_id":"` + procedure + `","version":"1","digest":"` + refundDigest(t) + `","rule_id":"` + rule +
		`","rule_version":"` + version + `","scope":"` + scope + `"`
	if seconds > 0 {
		s += `,"expires_seconds":` + strconv.Itoa(seconds)
	}
	return s + "}"
}

// route4Doc is a v1alpha4 route document of tenant and project naming rules.
func route4Doc(tenant, project string, rules ...string) string {
	return withLift(`{"kind":"reaction-route/v1alpha4","route_id":"refunds","serial":4,"tenant_id":"` + tenant +
		`","project_id":"` + project + `","lift_public_key":"LIFTKEY","rules":[` + strings.Join(rules, ",") + `]}`)
}

// route4Rules is a run rule and an agent rule of REPEATED_DENIAL version 2
// for the refund procedure, and a principal rule of it for refund-b, each
// lasting at most an hour.
func route4Rules(t testing.TB) []string {
	return []string{
		rule4(t, "refund", "STEP_OUTSIDE_PROCEDURE", "1", "run", 3600),
		rule4(t, "refund", "REPEATED_DENIAL", "2", "agent", 3600),
		rule4(t, "refund-b", "REPEATED_DENIAL", "2", "principal", 3600),
	}
}

func route4(t testing.TB) reaction.Route {
	t.Helper()
	r, err := reaction.ParseRoute([]byte(route4Doc(r4Tenant, r4Project, route4Rules(t)...)))
	if err != nil {
		t.Fatalf("ParseRoute of a v1alpha4 route: %v", err)
	}
	return r
}

// line4 is the canonical line of members, as canon spells it.
func line4(t testing.TB, members map[string]any) string {
	t.Helper()
	raw, err := canon.Canonicalize(members)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func header4(t testing.TB, r reaction.Route) string {
	return line4(t, map[string]any{"kind": "header", "version": "4.0", "list_id": r4List, "route_id": r.ID(),
		"route_serial": r.Serial(), "route_digest": r.Digest()})
}

// stop4 is a 4.0 stop line of finding under REPEATED_DENIAL 2 of procedure,
// of scope and subject, about run run-a, created an hour before clock0 plus
// offset and lasting an hour.
func stop4(t testing.TB, tenant, project, procedure, scope, subject, finding string, offset time.Duration) string {
	created := clock0.Add(-time.Hour + offset)
	return line4(t, map[string]any{"kind": "stop", "version": "4.0", "entry_id": reaction.EntryID(finding),
		"tenant_id": tenant, "project_id": project, "run_id": "run-a", "finding_id": finding, "scope": scope,
		"subject": subject, "procedure_id": procedure, "procedure_version": "1", "procedure_digest": refundDigest(t),
		"rule_id": "REPEATED_DENIAL", "rule_version": "2", "created_at": policy.FormatIssuedAt(created),
		"expires_at": policy.FormatIssuedAt(created.Add(time.Hour))})
}

// agentStop4 is a stop of the agent r4Agent of project, created 30 minutes
// before clock0.
func agentStop4(t testing.TB, project string) string {
	return stop4(t, r4Tenant, project, "refund", "agent", r4Agent, "fnd-agent", 30*time.Minute)
}

// lift4Body is a v1alpha4 lift's canonical body.
func lift4Body(t testing.TB, list, routeDigest, scope, subject string, through int64) string {
	return line4(t, map[string]any{"kind": "reaction-lift/v1alpha4", "list_id": list, "route_digest": routeDigest,
		"scope": scope, "subject": subject, "through_line": through})
}

// liftLine4 is a 4.0 lift line naming scope, subject and through, holding
// body signed by key under the lift payload type.
func liftLine4(t testing.TB, key ed25519.PrivateKey, body, scope, subject string, through int64) string {
	t.Helper()
	sig, err := bundle.SignBytesAs(reaction.LiftPayloadType, []byte(body), key)
	if err != nil {
		t.Fatal(err)
	}
	return line4(t, map[string]any{"kind": "lift", "version": "4.0", "scope": scope, "subject": subject,
		"through_line": through, "envelope": map[string]any{
			"payloadType": reaction.LiftPayloadType, "payload": base64.StdEncoding.EncodeToString([]byte(body)),
			"signatures": []any{map[string]any{"keyid": keyIDOf(key), "sig": base64.StdEncoding.EncodeToString(sig)}},
		}})
}

func list4(lines ...string) []byte { return []byte(strings.Join(lines, "\n") + "\n") }

func TestAV1Alpha4RouteNamesItsProjectAndAScopePerRule(t *testing.T) {
	r := route4(t)
	if r.TenantID() != r4Tenant || r.ProjectID() != r4Project || r.PlaneID() != "" || r.Serial() != 4 {
		t.Fatalf("route = tenant %q project %q plane %q serial %d", r.TenantID(), r.ProjectID(), r.PlaneID(), r.Serial())
	}
	rules := r.Rules()
	if len(rules) != 3 || rules[0].Scope != "run" || rules[1].Scope != "agent" || rules[2].Scope != "principal" ||
		rules[1].Lifetime != time.Hour {
		t.Fatalf("rules = %+v", rules)
	}
}

func TestAV1Alpha4RouteVerifiesUnderTheKeyThatSignedIt(t *testing.T) {
	r := route4(t)
	env, err := reaction.SignRoute(r, routeKey())
	if err != nil {
		t.Fatalf("SignRoute: %v", err)
	}
	got, err := reaction.VerifyRoute(env, pubOf(routeKey()))
	if err != nil || got.Digest() != r.Digest() || got.ProjectID() != r4Project {
		t.Fatalf("VerifyRoute = %q %q, %v", got.Digest(), got.ProjectID(), err)
	}
	if _, err := reaction.VerifyRoute(env, pubOf(liftKey())); err == nil {
		t.Fatal("a v1alpha4 route verified under another key than the one that signed it")
	}
}

func TestAV1Alpha4WiderRuleNeedsALifetimeAndRepeatedDenialTwo(t *testing.T) {
	for _, c := range []struct {
		name string
		rule string
		want error
	}{
		{"an agent rule of REPEATED_DENIAL 2 with a lifetime", rule4(t, "refund", "REPEATED_DENIAL", "2", "agent", 3600), nil},
		{"a principal rule of REPEATED_DENIAL 2 with a lifetime", rule4(t, "refund", "REPEATED_DENIAL", "2", "principal", 60), nil},
		{"a run rule with no lifetime", rule4(t, "refund", "STEP_OUTSIDE_PROCEDURE", "1", "run", 0), nil},
		{"an agent rule with no lifetime", rule4(t, "refund", "REPEATED_DENIAL", "2", "agent", 0), reaction.ErrRouteLifetime},
		{"a principal rule with no lifetime", rule4(t, "refund", "REPEATED_DENIAL", "2", "principal", 0), reaction.ErrRouteLifetime},
		{"an agent rule of STEP_OUTSIDE_PROCEDURE", rule4(t, "refund", "STEP_OUTSIDE_PROCEDURE", "1", "agent", 3600), reaction.ErrRouteScope},
		{"a principal rule of RESOURCE_OUTSIDE_RUN", rule4(t, "refund", "RESOURCE_OUTSIDE_RUN", "1", "principal", 3600), reaction.ErrRouteScope},
		{"an agent rule of REPEATED_DENIAL 1", rule4(t, "refund", "REPEATED_DENIAL", "1", "agent", 3600), reaction.ErrRouteScope},
		{"a rule of no scope the grammar names", rule4(t, "refund", "REPEATED_DENIAL", "2", "tenant", 3600), reaction.ErrRouteScope},
	} {
		_, err := reaction.ParseRoute([]byte(route4Doc(r4Tenant, r4Project, c.rule)))
		switch {
		case c.want == nil && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != nil:
			expectOnly(t, c.name, err, c.want, routeRefusals())
		}
	}
}

// retiredRouteDoc is a v1alpha1 route document.
func retiredRouteDoc() string {
	return withLift(`{"kind":"reaction-route/v1alpha1","lift_public_key":"LIFTKEY","route_id":"refunds","rules":[` +
		`{"digest":"` + procDigest + `","expires_seconds":3600,"procedure_id":"refund","rule_id":"STEP_OUTSIDE_PROCEDURE",` +
		`"rule_version":"1","version":"3"}],"scope":"run","serial":7,"tenant_id":"acme"}`)
}

// namesTheWayForward fails unless err names route sign and stops init.
func namesTheWayForward(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "route sign") || !strings.Contains(err.Error(), "stops init") {
		t.Errorf("%s: %v, want a refusal naming route sign and stops init", what, err)
	}
}

func TestAV1Alpha1RouteIsRefusedNamingRouteSignAndStopsInit(t *testing.T) {
	doc := []byte(retiredRouteDoc())
	_, err := reaction.ParseRoute(doc)
	namesTheWayForward(t, "ParseRoute", err)
	_, err = reaction.ParseRouteDocument(doc)
	namesTheWayForward(t, "ParseRouteDocument", err)
	sig, err := bundle.SignBytesAs(reaction.RoutePayloadType, doc, routeKey())
	if err != nil {
		t.Fatal(err)
	}
	env := reaction.Envelope{PayloadType: reaction.RoutePayloadType, Payload: doc,
		Signatures: []reaction.Signature{{KeyID: keyIDOf(routeKey()), Signature: sig}}}
	_, err = reaction.VerifyRoute(env, pubOf(routeKey()))
	namesTheWayForward(t, "VerifyRoute", err)
	_, err = reaction.VerifyCarrySource(env, pubOf(routeKey()))
	namesTheWayForward(t, "VerifyCarrySource", err)
}

func TestAV1Alpha4StopOfAnotherProjectsAgentIsRefused(t *testing.T) {
	r := route4(t)
	l, err := reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), agentStop4(t, r4Project)), clock0, poll)
	if err != nil {
		t.Fatalf("the plane's own project's agent stop: %v", err)
	}
	if es := l.Entries(); len(es) != 1 || es[0].Target() != (reaction.Target{Scope: "agent", Subject: r4Agent}) ||
		es[0].ProjectID != r4Project {
		t.Fatalf("entries = %+v", es)
	}
	_, err = reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), agentStop4(t, "billing")), clock0, poll)
	if !errors.Is(err, reaction.ErrStopRefused) || !errors.Is(err, reaction.ErrClaimProject) {
		t.Fatalf("another project's agent stop: %v, want the stop refused for its project", err)
	}
	other := stop4(t, "globex", r4Project, "refund", "agent", r4Agent, "fnd-agent", 0)
	_, err = reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), other), clock0, poll)
	if !errors.Is(err, reaction.ErrStopRefused) || !errors.Is(err, reaction.ErrClaimTenant) {
		t.Fatalf("another tenant's agent stop: %v, want the stop refused for its tenant", err)
	}
	wrongScope := stop4(t, r4Tenant, r4Project, "refund", "principal", r4Principal, "fnd-p", 0)
	_, err = reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), wrongScope), clock0, poll)
	if !errors.Is(err, reaction.ErrStopRefused) || !errors.Is(err, reaction.ErrClaimScope) {
		t.Fatalf("a principal stop under the procedure's agent rule: %v, want the stop refused for its scope", err)
	}
}

func covered4(t testing.TB, project string) string {
	return line4(t, map[string]any{"kind": "covered", "version": "4.0", "finding_id": "fnd-c", "tenant_id": r4Tenant,
		"project_id": project, "run_id": "run-a", "scope": "agent", "subject": r4Agent,
		"created_at": policy.FormatIssuedAt(clock0.Add(-time.Minute))})
}

func TestAV1Alpha4CoveredLineOfAnotherProjectIsRefused(t *testing.T) {
	r := route4(t)
	if _, err := reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), covered4(t, r4Project)), clock0, poll); err != nil {
		t.Fatalf("a covered line of the plane's project: %v", err)
	}
	_, err := reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), covered4(t, "billing")), clock0, poll)
	if !errors.Is(err, reaction.ErrCoveredRun) {
		t.Fatalf("a covered line of another project: %v, want ErrCoveredRun", err)
	}
}

func TestAV1Alpha4LiftIsTheLiftKeysForItsScopeSubjectListAndLine(t *testing.T) {
	r := route4(t)
	own := func(scope, subject string, through int64) string {
		return lift4Body(t, r4List, r.Digest(), scope, subject, through)
	}
	for _, c := range []struct {
		name string
		key  ed25519.PrivateKey
		body string
		want error
	}{
		{"the lift key's lift of the agent through line 2", liftKey(), own("agent", r4Agent, 2), nil},
		{"a lift signed by the route key", routeKey(), own("agent", r4Agent, 2), reaction.ErrLiftUnsigned},
		{"a lift signed by a stranger", seededKey(0x21), own("agent", r4Agent, 2), reaction.ErrLiftUnsigned},
		{"a lift signed for another agent", liftKey(), own("agent", "agent-8", 2), reaction.ErrLiftMismatch},
		{"a lift signed for the principal scope", liftKey(), own("principal", r4Agent, 2), reaction.ErrLiftMismatch},
		{"a lift signed for another line", liftKey(), own("agent", r4Agent, 1), reaction.ErrLiftMismatch},
		{"a lift signed for another list", liftKey(), lift4Body(t, "list-5", r.Digest(), "agent", r4Agent, 2), reaction.ErrLiftMismatch},
		{"a lift signed for another route", liftKey(), lift4Body(t, r4List, docDigest, "agent", r4Agent, 2), reaction.ErrLiftMismatch},
	} {
		content := list4(header4(t, r), agentStop4(t, r4Project), liftLine4(t, c.key, c.body, "agent", r4Agent, 2))
		l, err := reaction.Judge(r, reaction.Prefix{}, content, clock0, poll)
		if c.want == nil {
			if err != nil || len(l.Entries()) != 0 {
				t.Errorf("%s: %d entries left, %v", c.name, len(l.Entries()), err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestAV1Alpha4LiftOfTheRunEndsNoAgentStop(t *testing.T) {
	r := route4(t)
	content := list4(header4(t, r), agentStop4(t, r4Project),
		liftLine4(t, liftKey(), lift4Body(t, r4List, r.Digest(), "run", "run-a", 2), "run", "run-a", 2))
	l, err := reaction.Judge(r, reaction.Prefix{}, content, clock0, poll)
	if err != nil || len(l.Entries()) != 1 {
		t.Fatalf("a lift of the run behind an agent stop: %d entries left, %v; want the agent stop kept", len(l.Entries()), err)
	}
}

func TestA10ListIsRefusedUnderAV1Alpha4RouteNamingStopsInit(t *testing.T) {
	r := route4(t)
	old := line4(t, map[string]any{"kind": "header", "version": "1.0", "list_id": r4List, "route_id": r.ID(),
		"route_serial": r.Serial(), "route_digest": r.Digest()})
	_, err := reaction.Judge(r, reaction.Prefix{}, list4(old), clock0, poll)
	if err == nil || !strings.Contains(err.Error(), "stops init") {
		t.Fatalf("a 1.0 list under a v1alpha4 route: %v, want a refusal naming stops init", err)
	}
	if _, err := reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r)), clock0, poll); err != nil {
		t.Fatalf("a 4.0 list of a header: %v", err)
	}
}

func TestAnAgentStopStopsOnlyItsAgentUntilItExpires(t *testing.T) {
	r := route4(t)
	content := list4(header4(t, r), agentStop4(t, r4Project))
	now := reaction.Snapshot{}.Next(r, content, clock0, poll)
	for _, c := range []struct {
		who  reaction.Subject
		want reaction.State
	}{
		{reaction.Subject{Tenant: r4Tenant, Agent: r4Agent, Principal: r4Principal}, reaction.Stopped},
		{reaction.Subject{Tenant: r4Tenant, Agent: "agent-8", Principal: r4Principal}, reaction.Clear},
		{reaction.Subject{Tenant: "globex", Agent: r4Agent, Principal: r4Principal}, reaction.Clear},
	} {
		state, _, m := now.ForSubject(c.who, clock0, time.Time{})
		if state != c.want || (c.want == reaction.Stopped) != m.Has(reaction.StopWider) {
			t.Errorf("%+v at clock0: %s %v, want %s", c.who, state, m, c.want)
		}
	}
	later := clock0.Add(31 * time.Minute)
	expired := reaction.Snapshot{}.Next(r, content, later, poll)
	state, _, m := expired.ForSubject(reaction.Subject{Tenant: r4Tenant, Agent: r4Agent, Principal: r4Principal}, later, time.Time{})
	if state != reaction.Clear || m != 0 {
		t.Fatalf("the agent once its stop expired: %s %v, want clear", state, m)
	}
}

func TestAPrincipalStopStopsItsPrincipal(t *testing.T) {
	r := route4(t)
	stop := stop4(t, r4Tenant, r4Project, "refund-b", "principal", r4Principal, "fnd-p", 30*time.Minute)
	snap := reaction.Snapshot{}.Next(r, list4(header4(t, r), stop), clock0, poll)
	if s, _, m := snap.ForSubject(reaction.Subject{Tenant: r4Tenant, Agent: r4Agent, Principal: r4Principal}, clock0, time.Time{}); s != reaction.Stopped || !m.Has(reaction.StopWider) {
		t.Fatalf("the stopped principal: %s %v", s, m)
	}
	if s, _, _ := snap.ForSubject(reaction.Subject{Tenant: r4Tenant, Agent: r4Agent, Principal: "user-8"}, clock0, time.Time{}); s != reaction.Clear {
		t.Fatalf("another principal: %s", s)
	}
}

// stopOfRule4 is a 4.0 stop of procedure under rule at version, of scope and
// subject, created 30 minutes before clock0 and lasting an hour.
func stopOfRule4(t testing.TB, procedure, scope, subject, rule, version string) string {
	created := clock0.Add(-30 * time.Minute)
	return line4(t, map[string]any{"kind": "stop", "version": "4.0", "entry_id": reaction.EntryID("fnd-old"),
		"tenant_id": r4Tenant, "project_id": r4Project, "run_id": "run-a", "finding_id": "fnd-old", "scope": scope,
		"subject": subject, "procedure_id": procedure, "procedure_version": "1", "procedure_digest": refundDigest(t),
		"rule_id": rule, "rule_version": version, "created_at": policy.FormatIssuedAt(created),
		"expires_at": policy.FormatIssuedAt(created.Add(time.Hour))})
}

// Under a v1alpha4 route an agent or principal stop of a superseded or
// retired rule version is refused as a rule the route does not name, though
// the route names REPEATED_DENIAL 2 for refund at scope agent and for
// refund-b at scope principal. A carry still brings a run's stop of such a
// version, which STEP_OUTSIDE_PROCEDURE 1's run rule of refund keeps.
func TestAV1Alpha4ListHoldsAWiderStopOnlyOfRepeatedDenialTwo(t *testing.T) {
	r := route4(t)
	judge := func(stop string) error {
		_, err := reaction.Judge(r, reaction.Prefix{}, list4(header4(t, r), stop), clock0, poll)
		return err
	}
	for _, c := range []struct{ procedure, scope, subject, rule, version string }{
		{"refund", "agent", r4Agent, "REPEATED_DENIAL", "2"},
		{"refund", "run", "run-a", "DENIED_ACTION_RETRIED_ARGUMENTS", "1"},
		{"refund", "run", "run-a", "DEADLINE_EXCEEDED", "1"},
	} {
		if err := judge(stopOfRule4(t, c.procedure, c.scope, c.subject, c.rule, c.version)); err != nil {
			t.Errorf("a %s stop of %s %s, a control: %v", c.scope, c.rule, c.version, err)
		}
	}
	for _, c := range []struct{ procedure, scope, subject, rule, version string }{
		{"refund", "agent", r4Agent, "DENIED_ACTION_RETRIED_ARGUMENTS", "1"},
		{"refund", "agent", r4Agent, "DENIED_ACTION_RETRIED_RESOURCE", "1"},
		{"refund", "agent", r4Agent, "REPEATED_DENIAL", "1"},
		{"refund-b", "principal", r4Principal, "REPEATED_DENIAL", "1"},
	} {
		err := judge(stopOfRule4(t, c.procedure, c.scope, c.subject, c.rule, c.version))
		if !errors.Is(err, reaction.ErrStopRefused) || !errors.Is(err, reaction.ErrClaimRule) {
			t.Errorf("a %s stop of %s %s: %v, want it refused as a rule the route does not name", c.scope, c.rule, c.version, err)
		}
	}
}
