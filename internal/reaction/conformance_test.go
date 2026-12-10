package reaction_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/reaction"
	"github.com/guardana/control/internal/reaction/signedstops"
	"github.com/guardana/control/internal/reaction/stoplist"
	"github.com/guardana/control/internal/trust"
)

const reactionSuite = "../../testdata/ports/reaction/cases.json"

// reactionRules are the rules this runner knows; a case of any other rule
// fails, so a rule added to the suite is never passed unread.
var reactionRules = []string{
	"route-key", "route-floor", "route-kind", "route-rules", "route-form", "plane-id", "route-operator",
	"header-operator", "header-binding", "list-header", "accepted-prefix", "stop-permitted", "superseded-rule",
	"retired-rule", "permits", "expiry", "tolerance", "lift-key", "lift-operator", "lift-scope", "lift-through",
	"line-order", "covered", "version", "line-form", "torn-line", "carried-list",
}

// suiteRefusals is every refusal a want may name. A verdict holds the
// refusal its want requires, may hold those its want also lists, and holds
// no other of these.
var suiteRefusals = map[string]error{
	"route_key": reaction.ErrRouteKey, "route_signature": reaction.ErrRouteSignature,
	"route_payload_type": reaction.ErrRoutePayloadType, "route_signatures": reaction.ErrRouteSignatures,
	"keys_equal": reaction.ErrKeysEqual, "route_kind": reaction.ErrRouteKind, "route_retired": reaction.ErrRouteRetired,
	"route_upgrade": reaction.ErrRouteUpgrade, "route_scope": reaction.ErrRouteScope, "route_lifetime": reaction.ErrRouteLifetime,
	"route_rule_stops": reaction.ErrRouteRuleStops, "route_not_canonical": reaction.ErrRouteNotCanonical,
	"route_repeated": reaction.ErrRouteRepeated, "route_member": reaction.ErrRouteMember, "route_value": reaction.ErrRouteValue,
	"route_below_floor": policystate.ErrRouteBelowFloor, "route_forked": policystate.ErrRouteForked,
	"signer_key": reaction.ErrSignerKey, "unvouched": reaction.ErrUnvouched, "other_plane": reaction.ErrOtherPlane,
	"other_file": reaction.ErrOtherFile, "header_unsigned": reaction.ErrHeaderUnsigned, "header_other": reaction.ErrHeaderOther,
	"list_route": reaction.ErrListRoute, "list_header": reaction.ErrListHeader, "list_shrunk": reaction.ErrListShrunk,
	"list_rewritten": reaction.ErrListRewritten, "stop_refused": reaction.ErrStopRefused,
	"claim_rule": reaction.ErrClaimRule, "claim_scope": reaction.ErrClaimScope, "claim_lifetime": reaction.ErrClaimLifetime,
	"claim_times": reaction.ErrClaimTimes, "claim_tenant": reaction.ErrClaimTenant, "claim_project": reaction.ErrClaimProject,
	"dated_ahead": reaction.ErrDatedAhead, "lift_unsigned": reaction.ErrLiftUnsigned, "lift_mismatch": reaction.ErrLiftMismatch,
	"signed_lift_unvouched": reaction.ErrSignedLiftUnvouched, "signed_lift_mismatch": reaction.ErrSignedLiftMismatch,
	"lift_order": reaction.ErrLiftOrder, "lift_again": reaction.ErrLiftAgain, "header_place": reaction.ErrHeaderPlace,
	"finding_again": reaction.ErrFindingAgain, "covered_run": reaction.ErrCoveredRun, "line_version": reaction.ErrLineVersion,
	"list_version": reaction.ErrListVersion, "list_retired": reaction.ErrListRetired, "list_upgrade": reaction.ErrListUpgrade,
	"entry_id": reaction.ErrEntryID, "line_time": reaction.ErrLineTime, "line_canonical": reaction.ErrLineCanonical,
	"line_member": reaction.ErrLineMember, "line_value": reaction.ErrLineValue, "line_json": reaction.ErrLineJSON,
	"list_below_floor": stoplist.ErrBelowFloor, "list_forked": stoplist.ErrForked, "list_chain": stoplist.ErrChain,
}

// suiteRosterSeed is the byte whose repetition is the seed of the trust
// root this runner signs the operators table's roster under.
const suiteRosterSeed = 0x72

type suiteKey struct {
	Seed      string `json:"seed"`
	PublicKey string `json:"public_key"`
	KeyID     string `json:"key_id"`
}

type suitePlane struct {
	PlaneID   string `json:"plane_id"`
	TenantID  string `json:"tenant_id"`
	ProjectID string `json:"project_id"`
	RouteFile string `json:"route_file"`
	ListFile  string `json:"list_file"`
}

type suiteOperator struct {
	Subject string `json:"subject"`
	Key     string `json:"key"`
	Level   string `json:"level"`
}

type suiteFloor struct {
	Serial int64  `json:"serial"`
	Digest string `json:"digest"`
}

type suiteClaim struct {
	TenantID         string `json:"tenant_id"`
	ProjectID        string `json:"project_id"`
	Scope            string `json:"scope"`
	ProcedureID      string `json:"procedure_id"`
	ProcedureVersion string `json:"procedure_version"`
	ProcedureDigest  string `json:"procedure_digest"`
	RuleID           string `json:"rule_id"`
	RuleVersion      string `json:"rule_version"`
	CreatedAt        string `json:"created_at"`
	ExpiresAt        string `json:"expires_at"`
}

type suiteStop struct {
	Line      int64  `json:"line"`
	FindingID string `json:"finding_id"`
	Scope     string `json:"scope"`
	Subject   string `json:"subject"`
	ExpiresAt string `json:"expires_at"`
}

type suiteWant struct {
	Refusal   string       `json:"refusal,omitempty"`
	MayAlso   []string     `json:"may_also,omitempty"`
	Line      *int64       `json:"line,omitempty"`
	Member    string       `json:"member,omitempty"`
	Stops     *[]suiteStop `json:"stops,omitempty"`
	Permitted bool         `json:"permitted,omitempty"`
}

type suiteCase struct {
	Rule       string      `json:"rule"`
	Case       string      `json:"case"`
	Control    bool        `json:"control,omitempty"`
	Layout     string      `json:"layout"`
	Judge      string      `json:"judge"`
	Route      string      `json:"route"`
	RouteFloor *suiteFloor `json:"route_floor,omitempty"`
	ListFloor  *suiteFloor `json:"list_floor,omitempty"`
	Before     []string    `json:"before,omitempty"`
	BeforeNow  string      `json:"before_now,omitempty"`
	Lines      []string    `json:"lines,omitempty"`
	Tail       string      `json:"tail,omitempty"`
	Claim      *suiteClaim `json:"claim,omitempty"`
	Now        string      `json:"now"`
	Tolerance  int64       `json:"tolerance_seconds"`
	Want       *suiteWant  `json:"want"`
}

type suiteFile struct {
	Port      string              `json:"port"`
	Format    string              `json:"format"`
	About     string              `json:"about"`
	Keys      map[string]suiteKey `json:"keys"`
	RouteKey  string              `json:"route_key"`
	Refusals  map[string]string   `json:"refusals"`
	Routes    map[string]string   `json:"routes"`
	Plane     suitePlane          `json:"plane"`
	Operators []suiteOperator     `json:"operators"`
	Cases     []suiteCase         `json:"cases"`
}

func readReactionSuite(t *testing.T) suiteFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(reactionSuite))
	if err != nil {
		t.Fatal(err)
	}
	var doc suiteFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Port != "reaction" || doc.Format != "0.1" || len(doc.Cases) == 0 {
		t.Fatalf("port %q format %q with %d cases", doc.Port, doc.Format, len(doc.Cases))
	}
	return doc
}

// TestTheJudgePassesTheReactionSuite runs every case of the suite through
// the route's readers, the route floor, Permits, the judges and the stop
// list floor, and fails on a case it did not run.
func TestTheJudgePassesTheReactionSuite(t *testing.T) {
	doc := readReactionSuite(t)
	checkSuiteKeys(t, doc)
	checkSuiteRefusals(t, doc)
	roster := suiteRoster(t, doc)
	used := map[string]bool{}
	ran := map[string]bool{}
	for _, c := range doc.Cases {
		id := c.Rule + "/" + c.Case
		if !slices.Contains(reactionRules, c.Rule) {
			t.Errorf("%s: rule %q is not one this runner knows", id, c.Rule)
			continue
		}
		if ran[id] {
			t.Errorf("%s: two cases share this id", id)
		}
		used[c.Route] = true
		t.Run(id, func(t *testing.T) { runSuiteCase(t, doc, roster, c) })
		ran[id] = true
	}
	for _, c := range doc.Cases {
		if id := c.Rule + "/" + c.Case; !ran[id] {
			t.Errorf("%s: not run", id)
		}
	}
	if len(ran) != len(doc.Cases) {
		t.Errorf("ran %d case(s) of %d", len(ran), len(doc.Cases))
	}
	for name := range doc.Routes {
		if !used[name] {
			t.Errorf("route %s is named by no case", name)
		}
	}
}

// checkSuiteRefusals holds the suite's refusals table to suiteRefusals:
// each name this runner knows is said, and no other is.
func checkSuiteRefusals(t *testing.T, doc suiteFile) {
	t.Helper()
	for name := range suiteRefusals {
		if doc.Refusals[name] == "" {
			t.Errorf("the suite does not say what refusal %s refuses", name)
		}
	}
	for name := range doc.Refusals {
		if _, ok := suiteRefusals[name]; !ok {
			t.Errorf("refusal %s is not one this runner knows", name)
		}
	}
}

// checkSuiteKeys holds every key the suite names to its seed, so the suite
// states how to make each signature in it again.
func checkSuiteKeys(t *testing.T, doc suiteFile) {
	t.Helper()
	if len(doc.Keys) == 0 {
		t.Fatal("the suite names no key")
	}
	for name, k := range doc.Keys {
		seed, err := hex.DecodeString(k.Seed)
		if err != nil || len(seed) != 1 {
			t.Errorf("key %s: seed %q is not one byte in hex", name, k.Seed)
			continue
		}
		pub := ed25519.NewKeyFromSeed(bytes.Repeat(seed, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		if policykey.FormatPublic(pub) != k.PublicKey || policykey.KeyID(pub) != k.KeyID {
			t.Errorf("key %s: public key %q and id %q are not its seed's", name, k.PublicKey, k.KeyID)
		}
	}
}

// checkSuiteWant refuses a case that states no verdict, more than one, or a
// permit of anything but a claim.
func checkSuiteWant(t *testing.T, c suiteCase) {
	t.Helper()
	w := c.Want
	if w == nil || (w.Refusal != "") == (w.Stops != nil || w.Permitted) || (w.Stops != nil && w.Permitted) {
		t.Fatal("the case states no want, or more than one")
	}
	if (w.Refusal != "") != (w.Line != nil) || (w.Refusal == "" && (len(w.MayAlso) > 0 || w.Member != "")) {
		t.Fatal("a refusal names its line, and only a refusal names a line, a member or other refusals")
	}
	if (c.Claim != nil) != w.Permitted && w.Refusal == "" {
		t.Fatal("only a claim is permitted, and a claim is permitted or refused")
	}
}

func runSuiteCase(t *testing.T, doc suiteFile, roster trust.Document, c suiteCase) {
	t.Helper()
	checkSuiteWant(t, c)
	w := c.Want
	now := suiteTime(t, c.Now)
	if c.Layout == "signed" {
		if err := roster.UsableAt(now); err != nil {
			t.Fatalf("the operators table's roster is not usable at the case's clock: %v", err)
		}
	}
	route, parsed, err := suiteRoute(t, doc, roster, c)
	if err == nil && c.RouteFloor != nil {
		err = suiteRouteFloor(t, route, *c.RouteFloor)
	}
	if err != nil {
		suiteRefused(t, w, err)
		return
	}
	if c.Claim != nil {
		suitePermits(t, w, suiteStopClaim(t, *c.Claim), route, parsed)
		return
	}
	l, err := suiteJudge(t, route, c, now)
	if err == nil && c.ListFloor != nil {
		err = signedstops.Check(policystate.StopsFloor{Tenant: doc.Plane.TenantID, Project: doc.Plane.ProjectID,
			Serial: c.ListFloor.Serial, Digest: c.ListFloor.Digest}, l.Header().Signed)
	}
	if err != nil {
		suiteRefused(t, w, err)
		return
	}
	if w.Stops == nil {
		t.Fatalf("the list is accepted, want %s", w.Refusal)
	}
	if got := suiteActive(l, now); !slices.Equal(got, *w.Stops) {
		t.Errorf("active stops %+v, want %+v", got, *w.Stops)
	}
}

// suitePermits holds Permits of the verified route and of the route
// ParseRoute read to the want.
func suitePermits(t *testing.T, w *suiteWant, claim reaction.StopClaim, routes ...reaction.Route) {
	t.Helper()
	for _, r := range routes {
		if err := r.Permits(claim); err != nil {
			suiteRefused(t, w, err)
		} else if !w.Permitted {
			t.Errorf("Permits = nil, want %s", w.Refusal)
		}
	}
}

// suiteActive is every stop of l no lift ended that is still active at now.
func suiteActive(l reaction.List, now time.Time) []suiteStop {
	got := []suiteStop{}
	for _, e := range l.Entries() {
		if e.ActiveAt(now, time.Time{}) {
			got = append(got, suiteStop{Line: e.Line, FindingID: e.FindingID, Scope: e.Scope, Subject: e.Subject,
				ExpiresAt: e.ExpiresAt.UTC().Format(time.RFC3339)})
		}
	}
	return got
}

// suiteRoute verifies the case's route file as its layout and judge read
// it, and reads its body again with ParseRoute, which must agree.
func suiteRoute(t *testing.T, doc suiteFile, roster trust.Document, c suiteCase) (reaction.Route, reaction.Route, error) {
	t.Helper()
	raw, ok := doc.Routes[c.Route]
	if !ok {
		t.Fatalf("the suite names no route %q", c.Route)
	}
	env, err := reaction.ParseRouteFile([]byte(raw))
	if err != nil {
		t.Fatalf("ParseRouteFile: %v", err)
	}
	route, err := suiteVerify(t, doc, roster, c, env)
	if err != nil {
		return reaction.Route{}, reaction.Route{}, err
	}
	parsed, err := reaction.ParseRoute(env.Payload)
	if err != nil {
		t.Fatalf("ParseRoute refuses the body VerifyRoute took: %v", err)
	}
	if parsed.Digest() != route.Digest() || !slices.Equal(parsed.Rules(), route.Rules()) {
		t.Fatalf("ParseRoute reads the body as digest %s with rules %+v, and the verified route is %s with %+v",
			parsed.Digest(), parsed.Rules(), route.Digest(), route.Rules())
	}
	return route, parsed, nil
}

// suiteVerify verifies env under the route key for layout route-key, and
// for layout signed through the product's voucher over the operators
// table's roster; a lift's judge reads it as the route a list is carried
// from.
func suiteVerify(t *testing.T, doc suiteFile, roster trust.Document, c suiteCase, env reaction.Envelope) (reaction.Route, error) {
	t.Helper()
	lift := c.Judge == "lift"
	if !lift && c.Judge != "plane" {
		t.Fatalf("judge %q is not one this runner knows", c.Judge)
	}
	switch c.Layout {
	case "route-key":
		key, ok := doc.Keys[doc.RouteKey]
		if !ok {
			t.Fatalf("the suite names no route key %q", doc.RouteKey)
		}
		pub, err := policykey.ParsePublic(key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if lift {
			return reaction.VerifyCarrySource(env, pub)
		}
		return reaction.VerifyRoute(env, pub)
	case "signed":
		p := doc.Plane
		v, err := signedstops.NewRoster(roster, reaction.Plane{ID: p.PlaneID, Tenant: p.TenantID, Project: p.ProjectID,
			RouteFile: p.RouteFile, ListFile: p.ListFile})
		if err != nil {
			t.Fatal(err)
		}
		if lift {
			return reaction.VerifySignedCarrySource(env, v)
		}
		return reaction.VerifySignedRoute(env, v)
	}
	t.Fatalf("layout %q is not one this runner knows", c.Layout)
	return reaction.Route{}, nil
}

// suiteRouteFloor raises a new route floor to f and then takes the route
// into it, as a plane does at start.
func suiteRouteFloor(t *testing.T, route reaction.Route, f suiteFloor) error {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "floor")
	if err := policystate.InitRoute(t.Context(), dir, route.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := policystate.RaiseRoute(t.Context(), dir, route.ID(), f.Serial, f.Digest); err != nil {
		t.Fatal(err)
	}
	_, err := policystate.RaiseRoute(t.Context(), dir, route.ID(), route.Serial(), route.Digest())
	return err
}

// suiteJudge judges the case's list: for the plane with Judge, and with
// JudgeFrom from no list, which must agree, or with JudgeFrom from the list
// accepted before; for a lift with JudgeForLift.
func suiteJudge(t *testing.T, route reaction.Route, c suiteCase, now time.Time) (reaction.List, error) {
	t.Helper()
	content := suiteContent(c.Lines, c.Tail)
	tolerance := time.Duration(c.Tolerance) * time.Second
	if c.Judge == "lift" {
		if c.Tolerance != 0 || c.Before != nil {
			t.Fatal("a lift's judge takes no tolerance and no list accepted before")
		}
		return reaction.JudgeForLift(route, content, now)
	}
	if c.Before != nil {
		before := now
		if c.BeforeNow != "" {
			before = suiteTime(t, c.BeforeNow)
		}
		from, err := reaction.Judge(route, reaction.Prefix{}, suiteContent(c.Before, ""), before, tolerance)
		if err != nil {
			t.Fatalf("the list accepted before is refused: %v", err)
		}
		return reaction.JudgeFrom(route, from, content, now, tolerance)
	}
	l, err := reaction.Judge(route, reaction.Prefix{}, content, now, tolerance)
	again, errAgain := reaction.JudgeFrom(route, reaction.List{}, content, now, tolerance)
	switch {
	case (err == nil) != (errAgain == nil):
		t.Fatalf("Judge = %v and JudgeFrom = %v", err, errAgain)
	case err != nil && err.Error() != errAgain.Error():
		t.Fatalf("Judge refuses with %q and JudgeFrom with %q", err, errAgain)
	case err == nil && !slices.Equal(l.Entries(), again.Entries()):
		t.Fatalf("Judge keeps %+v and JudgeFrom %+v", l.Entries(), again.Entries())
	}
	return l, err
}

// suiteRefused holds err to a want: it holds the refusal the want requires,
// no refusal the want does not list, the want's line and its member.
func suiteRefused(t *testing.T, w *suiteWant, err error) {
	t.Helper()
	if w.Refusal == "" {
		t.Fatalf("refused with %v, want it taken", err)
	}
	allowed := suiteAllowed(t, w)
	if s, ok := suiteRefusals[w.Refusal]; ok && !errors.Is(err, s) {
		t.Errorf("the verdict does not hold refusal %s: %v", w.Refusal, err)
	}
	for name, sentinel := range suiteRefusals {
		if errors.Is(err, sentinel) && !slices.Contains(allowed, name) {
			t.Errorf("the verdict holds refusal %s, which the case does not list: %v", name, err)
		}
	}
	if got := suiteLine(err); got != *w.Line {
		t.Errorf("refused at line %d, want %d: %v", got, *w.Line, err)
	}
	if w.Member != "" && !slices.ContainsFunc(allowed, func(name string) bool {
		s, ok := suiteRefusals[name]
		return ok && strings.Contains(err.Error(), s.Error()+": "+w.Member)
	}) {
		t.Errorf("the refusal names no member %s: %v", w.Member, err)
	}
}

// suiteAllowed is the refusal w requires and those it also lists, each a
// refusal this runner knows and none listed twice.
func suiteAllowed(t *testing.T, w *suiteWant) []string {
	t.Helper()
	allowed := append([]string{w.Refusal}, w.MayAlso...)
	for i, name := range allowed {
		if _, ok := suiteRefusals[name]; !ok {
			t.Errorf("refusal %s is not one this runner knows", name)
		}
		if slices.Contains(allowed[:i], name) {
			t.Errorf("refusal %s is listed twice", name)
		}
	}
	return allowed
}

// suiteLine is the line a refusal names: a LineError's, or the line a
// judge from an accepted list names before its refusal, and 0 for none.
// JudgeFrom names that line only in its text, so reading it there is this
// runner's own and no part of the suite.
func suiteLine(err error) int64 {
	if le := (*reaction.LineError)(nil); errors.As(err, &le) {
		return le.Line
	}
	if rest, ok := strings.CutPrefix(err.Error(), "line "); ok {
		if n, _, ok := strings.Cut(rest, ":"); ok {
			if line, perr := strconv.ParseInt(n, 10, 64); perr == nil {
				return line
			}
		}
	}
	return 0
}

func suiteContent(lines []string, tail string) []byte {
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), '\n')
	}
	return append(out, tail...)
}

func suiteTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func suiteStopClaim(t *testing.T, c suiteClaim) reaction.StopClaim {
	t.Helper()
	return reaction.StopClaim{TenantID: c.TenantID, ProjectID: c.ProjectID, Scope: c.Scope, ProcedureID: c.ProcedureID,
		ProcedureVersion: c.ProcedureVersion, ProcedureDigest: c.ProcedureDigest, RuleID: c.RuleID, RuleVersion: c.RuleVersion,
		CreatedAt: suiteTime(t, c.CreatedAt), ExpiresAt: suiteTime(t, c.ExpiresAt)}
}

// suiteRoster is a trust roster naming each operator of the operators table
// with a grant over the plane's tenant and project at its level, signed under
// the root suiteRosterSeed makes and verified as a plane verifies it.
func suiteRoster(t *testing.T, doc suiteFile) trust.Document {
	t.Helper()
	keys := make([]any, 0, len(doc.Operators))
	for _, op := range doc.Operators {
		k, ok := doc.Keys[op.Key]
		if !ok {
			t.Fatalf("operator %s names no key of the suite: %q", op.Subject, op.Key)
		}
		keys = append(keys, map[string]any{"keyId": k.KeyID, "alg": "ed25519", "role": "operator", "subject": op.Subject,
			"publicKey": k.PublicKey,
			"grants":    []any{map[string]any{"tenant": doc.Plane.TenantID, "project": doc.Plane.ProjectID, "level": op.Level}}})
	}
	body, err := canon.Canonicalize(map[string]any{"kind": trust.DocumentKind, "rosterId": "reaction-suite", "serial": int64(1),
		"issuedAt": "2026-12-08T00:00:00Z", "expiresAt": "2026-12-09T00:00:00Z", "keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	root := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{suiteRosterSeed}, ed25519.SeedSize))
	sig, err := bundle.SignBytesAs(trust.PayloadType, body, root)
	if err != nil {
		t.Fatal(err)
	}
	pub := root.Public().(ed25519.PublicKey)
	env := trust.Envelope{PayloadType: trust.PayloadType, Payload: body,
		Signatures: []trust.Signature{{KeyID: policykey.KeyID(pub), Signature: sig}}}
	roster, err := trust.VerifyDocument(env, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(roster.Keys()) != len(doc.Operators) || len(doc.Operators) == 0 {
		t.Fatalf("the roster names %d key(s) for %d operator(s)", len(roster.Keys()), len(doc.Operators))
	}
	return roster
}
