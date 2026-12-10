package reaction_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	About     suiteAbout          `json:"about"`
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

type suiteDocument struct {
	PayloadType string   `json:"payload_type,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Version     string   `json:"version,omitempty"`
	Members     []string `json:"members"`
	Optional    []string `json:"optional,omitempty"`
}

type suiteRule struct {
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	ReplacedBy  string `json:"replaced_by,omitempty"`
	Wider       *bool  `json:"wider,omitempty"`
}

type suiteAbout struct {
	Text      string                   `json:"text"`
	Documents map[string]suiteDocument `json:"documents"`
	Canonical []string                 `json:"canonical"`
	Rules     struct {
		Stopping   []suiteRule `json:"stopping"`
		Wider      []suiteRule `json:"wider"`
		Superseded []suiteRule `json:"superseded"`
		Retired    []suiteRule `json:"retired"`
	} `json:"rules"`
	Lifetime struct {
		Min     int64 `json:"min"`
		Max     int64 `json:"max"`
		Default int64 `json:"default"`
	} `json:"lifetime_seconds"`
	EntryID struct {
		Prefix    string `json:"prefix"`
		Domain    string `json:"domain"`
		HexDigits int    `json:"hex_digits"`
	} `json:"entry_id"`
	Order []struct {
		Step     string   `json:"step"`
		Refusals []string `json:"refusals"`
	} `json:"order"`
	NamesMember []string `json:"names_member"`
}

// aboutKinds is the payload type and kind of each document about names that
// has them, as the reaction package spells them.
var aboutKinds = map[string][2]string{
	"route v1alpha4": {reaction.RoutePayloadType, reaction.RouteKind},
	"route v1alpha3": {reaction.SignedRoutePayloadType, reaction.SignedRouteKindV3},
	"header 3.0":     {reaction.SignedHeaderPayloadType, reaction.SignedHeaderKindV3},
	"lift v1alpha4":  {reaction.LiftPayloadType, reaction.LiftKind},
	"lift v1alpha3":  {reaction.SignedLiftPayloadType, reaction.SignedLiftKindV3},
}

// TestTheReactionSuiteStatesWhatTheJudgeHolds holds what the suite's about
// states as data to the reaction package: payload types and kinds, each
// document's members as the package refuses one dropped or a stranger added,
// the rule tables, the lifetimes, the entry id and the two digests; and the
// order and names_member to the refusals the suite names, which no table of
// the package lists.
func TestTheReactionSuiteStatesWhatTheJudgeHolds(t *testing.T) {
	doc := readReactionSuite(t)
	if doc.About.Text == "" {
		t.Fatal("the about text is empty")
	}
	checkAboutKinds(t, doc.About)
	roster := suiteRoster(t, doc)
	for name, d := range doc.About.Documents {
		t.Run(name, func(t *testing.T) { checkAboutMembers(t, doc, roster, name, d) })
	}
	checkAboutRules(t, doc)
	checkAboutLifetime(t, doc)
	checkAboutEntryID(t, doc.About)
	checkAboutDigests(t, doc)
	checkAboutRefusals(t, doc)
}

func checkAboutKinds(t *testing.T, a suiteAbout) {
	t.Helper()
	for name := range aboutKinds {
		if _, ok := a.Documents[name]; !ok {
			t.Errorf("about names no document %q", name)
		}
	}
	for name, d := range a.Documents {
		if problem := aboutKindProblem(name, d); problem != "" {
			t.Errorf("%s: %s", name, problem)
		}
	}
	for _, name := range a.Canonical {
		if _, ok := a.Documents[name]; !ok {
			t.Errorf("canonical names %q, which documents does not", name)
		}
	}
}

// aboutKindProblem is what d states against the package's payload type,
// kind and version of the document named name, or "".
func aboutKindProblem(name string, d suiteDocument) string {
	got := [3]string{d.PayloadType, d.Kind, d.Version}
	if want, ok := aboutKinds[name]; ok {
		if got != [3]string{want[0], want[1], ""} {
			return fmt.Sprintf("payload type, kind and version %q, the package's are %q and %q", got, want[0], want[1])
		}
		return ""
	}
	if name == "rule" {
		if got != [3]string{} {
			return "a payload type, kind or version stated for a member of a route"
		}
		return ""
	}
	if name != "line "+d.Kind+" "+d.Version || d.PayloadType != "" || !slices.Contains([]string{reaction.ListVersion, reaction.SignedListVersionV3}, d.Version) {
		return fmt.Sprintf("not a line of a kind and a version 4.0 or 3.0 the name states: %+v", d)
	}
	return ""
}

// aboutInstance is a document of the kind about names, taken from the
// suite, and verdict, the package's answer to that document with members in
// place of its own.
type aboutInstance struct {
	members map[string]any
	verdict func(map[string]any) error
}

// checkAboutMembers holds d's members to an instance of the document from
// the suite: the instance taken, holding every required member and no
// other, refused without any required member and with a stranger added, and
// taken without an optional one it holds.
func checkAboutMembers(t *testing.T, doc suiteFile, roster trust.Document, name string, d suiteDocument) {
	in := findAboutInstance(t, doc, roster, name, d)
	if err := in.verdict(maps.Clone(in.members)); err != nil {
		t.Fatalf("the suite's own document is refused: %v", err)
	}
	for k := range in.members {
		if !slices.Contains(d.Members, k) {
			t.Errorf("the suite's document holds %q, which members does not list", k)
		}
	}
	for _, k := range d.Members {
		checkAboutDrop(t, in, k, slices.Contains(d.Optional, k))
	}
	for _, k := range d.Optional {
		if !slices.Contains(d.Members, k) {
			t.Errorf("optional names %q, which members does not", k)
		}
	}
	added := maps.Clone(in.members)
	added["stranger"] = "x"
	if in.verdict(added) == nil {
		t.Error("taken with a member it does not have")
	}
}

// checkAboutDrop holds in without member k to what about states of it:
// taken when k is optional, refused when it is required.
func checkAboutDrop(t *testing.T, in aboutInstance, k string, optional bool) {
	t.Helper()
	if _, ok := in.members[k]; !ok {
		if !optional {
			t.Errorf("the suite's document lacks the required member %q", k)
		}
		return
	}
	dropped := maps.Clone(in.members)
	delete(dropped, k)
	switch err := in.verdict(dropped); {
	case optional && err != nil:
		t.Errorf("without the optional member %q: refused: %v", k, err)
	case !optional && err == nil:
		t.Errorf("taken without the required member %q", k)
	}
}

func findAboutInstance(t *testing.T, doc suiteFile, roster trust.Document, name string, d suiteDocument) aboutInstance {
	t.Helper()
	switch name {
	case "route v1alpha4", "route v1alpha3":
		return aboutInstance{members: aboutRouteBody(t, doc, d.Kind), verdict: parseRouteMembers}
	case "rule":
		return aboutRuleInstance(t, doc)
	}
	kind, version, body := d.Kind, d.Version, false
	switch name {
	case "header 3.0":
		kind, version, body = "header", reaction.SignedListVersionV3, true
	case "lift v1alpha4":
		kind, version, body = "lift", reaction.ListVersion, true
	case "lift v1alpha3":
		kind, version, body = "lift", reaction.SignedListVersionV3, true
	}
	return aboutLineInstance(t, doc, roster, name, kind, version, body)
}

// aboutRuleInstance is the first rule of the suite's v1alpha4 route, judged
// as a member of that route.
func aboutRuleInstance(t *testing.T, doc suiteFile) aboutInstance {
	t.Helper()
	route := aboutRouteBody(t, doc, reaction.RouteKind)
	rules, first := aboutRules(t, route)
	return aboutInstance{members: first, verdict: func(m map[string]any) error {
		r := maps.Clone(route)
		r["rules"] = append([]any{m}, rules[1:]...)
		return parseRouteMembers(r)
	}}
}

// aboutRules is route's rules and the first of them.
func aboutRules(t *testing.T, route map[string]any) ([]any, map[string]any) {
	t.Helper()
	rules, _ := route["rules"].([]any)
	if len(rules) == 0 {
		t.Fatal("the suite's v1alpha4 route names no rule")
	}
	first, ok := rules[0].(map[string]any)
	if !ok {
		t.Fatal("the suite's v1alpha4 route names a rule that is not an object")
	}
	return rules, first
}

// aboutLineInstance is the first line of kind and version a control of the
// suite holds, judged by ParseLine, or the signed body of that line when
// body is set.
func aboutLineInstance(t *testing.T, doc suiteFile, roster trust.Document, name, kind, version string, body bool) aboutInstance {
	t.Helper()
	for _, c := range doc.Cases {
		if !c.Control || c.Before != nil || c.ListFloor != nil || c.Want.Stops == nil {
			continue
		}
		for i, raw := range c.Lines {
			line := aboutObject(t, []byte(raw))
			if line["kind"] != kind || line["version"] != version {
				continue
			}
			if !body {
				return aboutInstance{members: line, verdict: func(m map[string]any) error {
					_, err := reaction.ParseLine(aboutCanonical(t, m))
					return err
				}}
			}
			return aboutBody(t, doc, roster, c, i, line, kind == "header")
		}
	}
	t.Fatalf("no control of the suite holds a %s", name)
	return aboutInstance{}
}

// aboutBody is the signed body of line i of c: a header's, judged by
// ParseLine, or a lift's, signed again by the key that signed it and judged
// with c's list.
func aboutBody(t *testing.T, doc suiteFile, roster trust.Document, c suiteCase, i int, line map[string]any, header bool) aboutInstance {
	t.Helper()
	env, _ := line["envelope"].(map[string]any)
	payload, err := base64.StdEncoding.DecodeString(fmt.Sprint(env["payload"]))
	if err != nil {
		t.Fatal(err)
	}
	sigs, _ := env["signatures"].([]any)
	if len(sigs) != 1 {
		t.Fatalf("line %d of %s/%s holds %d signatures", i+1, c.Rule, c.Case, len(sigs))
	}
	sig, _ := sigs[0].(map[string]any)
	var signer ed25519.PrivateKey
	for _, k := range doc.Keys {
		if k.KeyID == sig["keyid"] {
			seed, err := hex.DecodeString(k.Seed)
			if err != nil || len(seed) != 1 {
				t.Fatalf("key %s: seed %q is not one byte in hex", k.KeyID, k.Seed)
			}
			signer = ed25519.NewKeyFromSeed(bytes.Repeat(seed, ed25519.SeedSize))
		}
	}
	if signer == nil {
		t.Fatalf("no key of the suite signed line %d of %s/%s", i+1, c.Rule, c.Case)
	}
	rewrite := func(m map[string]any) []byte {
		body := aboutCanonical(t, m)
		s, err := bundle.SignBytesAs(fmt.Sprint(env["payloadType"]), body, signer)
		if err != nil {
			t.Fatal(err)
		}
		e, l := maps.Clone(env), maps.Clone(line)
		e["payload"] = base64.StdEncoding.EncodeToString(body)
		e["signatures"] = []any{map[string]any{"keyid": sig["keyid"], "sig": base64.StdEncoding.EncodeToString(s)}}
		l["envelope"] = e
		return aboutCanonical(t, l)
	}
	in := aboutInstance{members: aboutObject(t, payload)}
	if header {
		in.verdict = func(m map[string]any) error {
			_, err := reaction.ParseLine(rewrite(m))
			return err
		}
		return in
	}
	in.verdict = func(m map[string]any) error {
		moved := c
		moved.Lines = slices.Clone(c.Lines)
		moved.Lines[i] = string(rewrite(m))
		route, _, err := suiteRoute(t, doc, roster, moved)
		if err != nil {
			return err
		}
		_, err = suiteJudge(t, route, moved, suiteTime(t, c.Now))
		return err
	}
	return in
}

func parseRouteMembers(m map[string]any) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	body, err := canon.CanonicalizeJSON(raw)
	if err != nil {
		return err
	}
	_, err = reaction.ParseRoute(body)
	return err
}

// aboutRouteBody is the members of the body of the suite's route file of
// kind.
func aboutRouteBody(t *testing.T, doc suiteFile, kind string) map[string]any {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(doc.Routes)) {
		env, err := reaction.ParseRouteFile([]byte(doc.Routes[name]))
		if err != nil {
			continue
		}
		if m := aboutObject(t, env.Payload); m["kind"] == kind {
			if _, err := reaction.ParseRoute(env.Payload); err == nil {
				return m
			}
		}
	}
	t.Fatalf("the suite holds no route of kind %s that the package reads", kind)
	return nil
}

func aboutObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func aboutCanonical(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := canon.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func stoppingRules(rs []suiteRule) []reaction.StoppingRule {
	out := make([]reaction.StoppingRule, 0, len(rs))
	for _, r := range rs {
		out = append(out, reaction.StoppingRule{ID: r.RuleID, Version: r.RuleVersion})
	}
	return out
}

// checkAboutRules holds the rule tables to the package's: its stopping,
// superseded and retired tables, MayStopWider, the version a superseded one
// is judged as, and whether a route may let a retired one stop an agent.
func checkAboutRules(t *testing.T, doc suiteFile) {
	t.Helper()
	r := doc.About.Rules
	stopping := stoppingRules(r.Stopping)
	if !slices.Equal(stopping, reaction.StoppingRules()) {
		t.Errorf("rules.stopping %v, the package's %v", stopping, reaction.StoppingRules())
	}
	var wider []reaction.StoppingRule
	for _, s := range reaction.StoppingRules() {
		if reaction.MayStopWider(s.ID, s.Version) {
			wider = append(wider, s)
		}
	}
	if got := stoppingRules(r.Wider); !slices.Equal(got, wider) {
		t.Errorf("rules.wider %v, the package's %v", got, wider)
	}
	if got := stoppingRules(r.Superseded); !slices.Equal(got, reaction.SupersededRules()) {
		t.Errorf("rules.superseded %v, the package's %v", got, reaction.SupersededRules())
	}
	for _, s := range r.Superseded {
		i := slices.IndexFunc(reaction.StoppingRules(), func(x reaction.StoppingRule) bool { return x.ID == s.RuleID })
		if i < 0 || reaction.StoppingRules()[i].Version != s.ReplacedBy || !reaction.Superseded(s.RuleID, s.RuleVersion) {
			t.Errorf("rules.superseded: %s %s is not judged as version %q", s.RuleID, s.RuleVersion, s.ReplacedBy)
		}
	}
	if got := stoppingRules(r.Retired); !slices.Equal(got, reaction.RetiredRules()) {
		t.Errorf("rules.retired %v, the package's %v", got, reaction.RetiredRules())
	}
	checkAboutRetiredWider(t, doc)
}

// checkAboutRetiredWider holds each retired rule's wider to the package's
// judgement of a route of an agent under that rule carried as a source.
func checkAboutRetiredWider(t *testing.T, doc suiteFile) {
	t.Helper()
	route := aboutRouteBody(t, doc, reaction.RouteKind)
	_, first := aboutRules(t, route)
	for _, s := range doc.About.Rules.Retired {
		agent := maps.Clone(first)
		agent["rule_id"], agent["rule_version"], agent["scope"], agent["expires_seconds"] = s.RuleID, s.RuleVersion, reaction.ScopeAgent, 3600
		withAgent := maps.Clone(route)
		withAgent["rules"] = []any{agent}
		raw := aboutCanonical(t, withAgent)
		parsed, err := reaction.ParseRoute(raw)
		if err == nil {
			err = reaction.CheckCarrySource(parsed)
		}
		if s.Wider == nil {
			t.Errorf("rules.retired: %s %s states no wider", s.RuleID, s.RuleVersion)
		} else if *s.Wider != (err == nil) {
			t.Errorf("rules.retired: %s %s states wider %t, and a route of an agent under it is refused: %v", s.RuleID, s.RuleVersion, *s.Wider, err)
		}
	}
}

// checkAboutLifetime holds lifetime_seconds to the package's bounds, and
// default to what Permits takes of a stop under a rule naming no lifetime.
func checkAboutLifetime(t *testing.T, doc suiteFile) {
	t.Helper()
	l := doc.About.Lifetime
	if l.Min != int64(reaction.MinLifetime/time.Second) || l.Max != int64(reaction.MaxLifetime/time.Second) {
		t.Errorf("lifetime_seconds %d to %d, the package's %v to %v", l.Min, l.Max, reaction.MinLifetime, reaction.MaxLifetime)
	}
	route, err := reaction.ParseRoute(aboutCanonical(t, aboutRouteBody(t, doc, reaction.RouteKind)))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(route.Rules(), func(r reaction.Rule) bool { return r.Lifetime == 0 })
	if i < 0 {
		t.Fatal("the v1alpha4 route names no rule without a lifetime")
	}
	rule := route.Rules()[i]
	created := suiteTime(t, doc.Cases[0].Now)
	claim := func(seconds int64) error {
		return route.Permits(reaction.StopClaim{TenantID: route.TenantID(), ProjectID: route.ProjectID(), Scope: rule.Scope,
			ProcedureID: rule.ProcedureID, ProcedureVersion: rule.ProcedureVersion, ProcedureDigest: rule.ProcedureDigest,
			RuleID: rule.RuleID, RuleVersion: rule.RuleVersion, CreatedAt: created, ExpiresAt: created.Add(time.Duration(seconds) * time.Second)})
	}
	if err := claim(l.Default); err != nil {
		t.Errorf("a stop of lifetime_seconds.default under a rule naming none is refused: %v", err)
	}
	if err := claim(l.Default + 1); !errors.Is(err, reaction.ErrClaimLifetime) {
		t.Errorf("a stop a second past lifetime_seconds.default: %v, want %v", err, reaction.ErrClaimLifetime)
	}
}

func checkAboutEntryID(t *testing.T, a suiteAbout) {
	t.Helper()
	e := a.EntryID
	if e.HexDigits <= 0 || e.HexDigits > 2*sha256.Size {
		t.Fatalf("entry_id.hex_digits %d", e.HexDigits)
	}
	for _, id := range []string{"f-1", "fnd-0123456789abcdef0123456789abcdef", "a finding"} {
		sum := sha256.Sum256([]byte(e.Domain + id))
		if got := e.Prefix + hex.EncodeToString(sum[:])[:e.HexDigits]; got != reaction.EntryID(id) {
			t.Errorf("entry_id of %q is %s as about states it and %s as the package derives it", id, got, reaction.EntryID(id))
		}
	}
}

// checkAboutDigests holds the route digest and the head digest as about
// states them to the package's.
func checkAboutDigests(t *testing.T, doc suiteFile) {
	t.Helper()
	for _, kind := range []string{reaction.RouteKind, reaction.SignedRouteKindV3} {
		body := aboutCanonical(t, aboutRouteBody(t, doc, kind))
		r, err := reaction.ParseRoute(body)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(body); r.Digest() != "sha256:"+hex.EncodeToString(sum[:]) {
			t.Errorf("%s: route digest %s, not the SHA-256 of its canonical body", kind, r.Digest())
		}
	}
	for _, c := range doc.Cases {
		if c.Layout != "signed" || len(c.Lines) == 0 {
			continue
		}
		l, err := reaction.ParseLine([]byte(c.Lines[0]))
		if err != nil || l.Kind != reaction.KindHeader {
			continue
		}
		if sum := sha256.Sum256(l.HeaderEnvelope.Payload); l.Header.Signed.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
			t.Errorf("%s/%s: head digest %s, not the SHA-256 of the signed body", c.Rule, c.Case, l.Header.Signed.Digest)
		}
		return
	}
	t.Error("no case holds a signed header")
}

// checkAboutRefusals holds order and names_member to the refusals table:
// every refusal is judged at some step, a step names only refusals, and a
// case naming a member names it under a refusal names_member lists.
func checkAboutRefusals(t *testing.T, doc suiteFile) {
	t.Helper()
	judged := map[string]bool{}
	for _, s := range doc.About.Order {
		if s.Step == "" || len(s.Refusals) == 0 {
			t.Errorf("an order step states no check or no refusal: %+v", s)
		}
		for _, name := range s.Refusals {
			if _, ok := doc.Refusals[name]; !ok {
				t.Errorf("order step %q names %s, which refusals does not", s.Step, name)
			}
			judged[name] = true
		}
	}
	for name := range doc.Refusals {
		if !judged[name] {
			t.Errorf("no order step judges %s", name)
		}
	}
	checkAboutNamesMember(t, doc)
}

// checkAboutNamesMember holds names_member to the refusals table and to the
// cases that name a member.
func checkAboutNamesMember(t *testing.T, doc suiteFile) {
	t.Helper()
	for _, name := range doc.About.NamesMember {
		if _, ok := doc.Refusals[name]; !ok {
			t.Errorf("names_member lists %s, which refusals does not", name)
		}
	}
	for _, c := range doc.Cases {
		if c.Want.Member != "" && !slices.Contains(doc.About.NamesMember, c.Want.Refusal) {
			t.Errorf("%s/%s names a member under %s, which names_member does not list", c.Rule, c.Case, c.Want.Refusal)
		}
	}
}
