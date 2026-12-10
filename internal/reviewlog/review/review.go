package review

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/strictjson"
	"github.com/guardana/control/pkg/contract"
)

// Kind is the format a review's body names.
const Kind = "finding-review/v1alpha1"

// The bounds of a review's strings and of a group it binds.
const (
	MaxIDBytes      = 128
	MaxNoteBytes    = 512
	MaxGroupMembers = 256
)

// ErrMalformed is every refusal of a review's form. It never quotes the
// review.
var ErrMalformed = errors.New("review: malformed")

// State is a review's state of its target. It is a closed set.
type State string

// The states. A closed review carries a disposition; an open one or one in
// review carries none.
const (
	StateOpen     State = "open"
	StateInReview State = "in_review"
	StateClosed   State = "closed"
)

// Disposition is what a closed review found. It is a closed set; the empty
// Disposition is none.
type Disposition string

// The dispositions.
const (
	DispositionConfirmedIssue Disposition = "confirmed_issue"
	DispositionFalsePositive  Disposition = "false_positive"
	DispositionAcceptedRisk   Disposition = "accepted_risk"
)

// ParseState reads a state's name, and false for one that is none.
func ParseState(s string) (State, bool) {
	st := State(s)
	return st, st == StateOpen || st == StateInReview || st == StateClosed
}

// ParseDisposition reads a disposition's name, and false for one that is
// none.
func ParseDisposition(s string) (Disposition, bool) {
	d := Disposition(s)
	return d, d == DispositionConfirmedIssue || d == DispositionFalsePositive || d == DispositionAcceptedRisk
}

// Member is one finding a group review binds and the verdict it saw.
type Member struct {
	FindingID, Verdict string
}

// Target is what a review is of: one finding and the verdict it saw, or a
// group whose members it binds, when Group.ID is set.
type Target struct {
	FindingID, Verdict string
	Group              Group
}

// ID is the id the target's revisions are counted under: the finding's id
// or the group's.
func (t Target) ID() string {
	if t.Group.ID != "" {
		return t.Group.ID
	}
	return t.FindingID
}

// Review is one review of a finding or of a group of findings, as an
// operator states it.
type Review struct {
	Tenant, Project string
	Target          Target
	State           State
	Disposition     Disposition
	// Note is the operator's own words, at most MaxNoteBytes of printable
	// text on one line; empty is none. Nothing fills it from a finding.
	Note string
	// Author is who the review names as its author: a claim unless an
	// authority vouches for it.
	Author string
	// Revision is the target's revision the review makes: one more than the
	// one it was written over.
	Revision int64
	// ReviewedAt is when the review was written, to the second.
	ReviewedAt time.Time
	// Alg and KeyID are the signer members of a review an operator signs:
	// both or neither.
	Alg, KeyID string
}

var (
	bodyMembers     = []string{"kind", "tenant_id", "project_id", "target", "state", "disposition", "note", "author", "revision", "reviewed_at", "alg", "keyId"}
	bodyRequired    = []string{"kind", "tenant_id", "project_id", "target", "state", "author", "revision", "reviewed_at"}
	findingMembers  = []string{"finding_id", "verdict"}
	groupMembers    = []string{"group_id", "by", "key", "members", "members_digest"}
	verdictsByName  = map[string]bool{"FINDING_VERDICT_CONFIRMED": true, "FINDING_VERDICT_SUSPECTED": true, "FINDING_VERDICT_INDETERMINATE": true}
	errNotCanonical = errors.New("review: malformed: not its own canonical JSON")
)

// VerdictName is a verdict's name as a review records it, and false for the
// unspecified verdict and every number no verdict has.
func VerdictName(v controlv1.FindingVerdict) (string, bool) {
	name, ok := controlv1.FindingVerdict_name[int32(v)]
	return name, ok && verdictsByName[name]
}

// Body is the review's canonical JSON body, refused as ErrMalformed when
// Check refuses the review.
func (r Review) Body() ([]byte, error) {
	if err := r.Check(); err != nil {
		return nil, err
	}
	return r.canonical(r.Target.members())
}

// Binding is what a review's statement binds besides the review: the
// reviews log it is written to, the roster and serial its operator was
// judged under when it was written, and the digest of its target's line of
// the revision before it, as LineDigest takes it, empty for revision 1.
type Binding struct {
	LogID, RosterID string
	RosterSerial    int64
	Base            string
}

// check refuses, as ErrMalformed, a binding of a log or roster id that is no
// identifier of at most MaxIDBytes, a serial outside 1 to policy.MaxSerial,
// and a base that is no digest, or given for revision 1 or not for another.
func (b Binding) check(revision int64) error {
	switch {
	case !boundID(b.LogID) || !boundID(b.RosterID) || b.RosterSerial < 1 || b.RosterSerial > policy.MaxSerial:
		return ErrMalformed
	case revision == 1 && b.Base != "", revision > 1 && !canon.ValidDigest(b.Base):
		return ErrMalformed
	}
	return nil
}

// Statement is what an operator signs of the review under b: its body with
// log_id, roster_id, roster_serial and, past revision 1, base_digest added,
// and a group's members replaced by members_seen_digest, a digest over them
// as the body spells them, so a group of MaxGroupMembers members is signed
// within the statement bound an authenticator holds. A statement is no body
// ParseBody reads.
func (r Review) Statement(b Binding) ([]byte, error) {
	if err := r.Check(); err != nil {
		return nil, err
	}
	if err := b.check(r.Revision); err != nil {
		return nil, err
	}
	target := r.Target.members()
	if r.Target.Group.ID != "" {
		seen, err := canon.Canonicalize(target["members"])
		if err != nil {
			return nil, ErrMalformed
		}
		sum := hashParts([]string{seenDomain, string(seen)})
		delete(target, "members")
		target["members_seen_digest"] = "sha256:" + hex.EncodeToString(sum[:])
	}
	m := r.bodyMap(target)
	m["log_id"], m["roster_id"], m["roster_serial"] = b.LogID, b.RosterID, b.RosterSerial
	if b.Base != "" {
		m["base_digest"] = b.Base
	}
	return canon.Canonicalize(m)
}

func (r Review) canonical(target map[string]any) ([]byte, error) {
	return canon.Canonicalize(r.bodyMap(target))
}

// bodyMap is every member of r's body, its target's being target.
func (r Review) bodyMap(target map[string]any) map[string]any {
	m := map[string]any{"kind": Kind, "tenant_id": r.Tenant, "project_id": r.Project, "target": target,
		"state": string(r.State), "author": r.Author, "revision": r.Revision, "reviewed_at": r.ReviewedAt.UTC().Format(time.RFC3339)}
	if r.Disposition != "" {
		m["disposition"] = string(r.Disposition)
	}
	if r.Note != "" {
		m["note"] = r.Note
	}
	if r.KeyID != "" {
		m["alg"], m["keyId"] = r.Alg, r.KeyID
	}
	return m
}

func (t Target) members() map[string]any {
	if t.Group.ID == "" {
		return map[string]any{"finding_id": t.FindingID, "verdict": t.Verdict}
	}
	key := make([]any, len(t.Group.Key))
	for i, k := range t.Group.Key {
		key[i] = k
	}
	members := make([]any, len(t.Group.Members))
	for i, m := range t.Group.Members {
		members[i] = map[string]any{"finding_id": m.FindingID, "verdict": m.Verdict}
	}
	return map[string]any{"group_id": t.Group.ID, "by": string(t.Group.By), "key": key, "members": members, "members_digest": t.Group.Digest}
}

// Check refuses, as ErrMalformed, a review this format cannot carry: a
// tenant, project, finding id or author that is no identifier of at most
// MaxIDBytes; a verdict that is none; a state that is none, a closed one
// without a disposition or another with one; a note past its bound, on more
// than one line or holding a control character; a revision from 1 to
// policy.MaxSerial; a time that is not whole seconds; signer members not both
// set; and a group whose id or digest is not that of its key and members, or
// whose members are not 1 to MaxGroupMembers findings in order of their ids,
// each named once.
func (r Review) Check() error {
	switch {
	case !boundID(r.Tenant) || !boundID(r.Project) || !boundID(r.Author):
		return ErrMalformed
	case !r.stateHolds() || !noteHolds(r.Note):
		return ErrMalformed
	case r.Revision < 1 || r.Revision > policy.MaxSerial:
		return ErrMalformed
	case r.ReviewedAt.IsZero() || r.ReviewedAt.Nanosecond() != 0 || !r.signerHolds():
		return ErrMalformed
	}
	return r.checkTarget()
}

// signerHolds reports whether the signer members are both absent, or both
// identifiers of at most MaxIDBytes.
func (r Review) signerHolds() bool {
	if r.Alg == "" && r.KeyID == "" {
		return true
	}
	return boundID(r.Alg) && boundID(r.KeyID)
}

func (r Review) stateHolds() bool {
	if _, ok := ParseState(string(r.State)); !ok {
		return false
	}
	if r.State == StateClosed {
		_, ok := ParseDisposition(string(r.Disposition))
		return ok
	}
	return r.Disposition == ""
}

func (r Review) checkTarget() error {
	t := r.Target
	if t.Group.ID == "" {
		if !boundID(t.FindingID) || !verdictsByName[t.Verdict] || len(t.Group.Members) != 0 || t.Group.Digest != "" {
			return ErrMalformed
		}
		return nil
	}
	if t.FindingID != "" || t.Verdict != "" {
		return ErrMalformed
	}
	return r.checkGroup()
}

// checkGroup holds r's group to its key and members: its id that of its key
// in r's tenant and project, and its digest that of its members, 1 to
// MaxGroupMembers findings in order of their ids, each named once.
func (r Review) checkGroup() error {
	g := r.Target.Group
	if len(g.Members) < 1 || len(g.Members) > MaxGroupMembers {
		return ErrMalformed
	}
	ids := make([]string, len(g.Members))
	for i, m := range g.Members {
		if !boundID(m.FindingID) || !verdictsByName[m.Verdict] || i > 0 && m.FindingID <= ids[i-1] {
			return ErrMalformed
		}
		ids[i] = m.FindingID
	}
	if !keyHolds(g.By, g.Key) || g.ID != GroupID(g.By, r.Tenant, r.Project, g.Key) || g.Digest != MembersDigest(ids) {
		return ErrMalformed
	}
	return nil
}

// boundID reports whether s is an identifier of at most MaxIDBytes.
func boundID(s string) bool {
	return len(s) <= MaxIDBytes && contract.CheckID(s) == nil
}

// noteHolds reports whether s is a note a review carries: at most
// MaxNoteBytes of valid UTF-8 with no control character, so it stays one
// line wherever it is printed.
func noteHolds(s string) bool {
	if len(s) > MaxNoteBytes || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			return false
		}
	}
	return true
}

// ParseBody reads a review's body: its own canonical JSON, of Kind, every
// member as Body writes it and as Check holds it.
func ParseBody(body []byte) (Review, error) {
	if c, err := canon.CanonicalizeJSON(body); err != nil || string(c) != string(body) {
		return Review{}, errNotCanonical
	}
	o, err := object(body, bodyMembers, bodyRequired)
	if err != nil {
		return Review{}, err
	}
	r, ok := scalars(o)
	if !ok {
		return Review{}, ErrMalformed
	}
	if r.Target, err = parseTarget(o["target"]); err != nil {
		return Review{}, err
	}
	if err := r.Check(); err != nil {
		return Review{}, err
	}
	return r, nil
}

// scalars reads every member of a body but its target.
func scalars(o strictjson.Object) (Review, bool) {
	var r Review
	var kind, state, disposition, at string
	required := str(o["kind"], &kind) && kind == Kind && str(o["tenant_id"], &r.Tenant) && str(o["project_id"], &r.Project) &&
		str(o["state"], &state) && str(o["author"], &r.Author) && str(o["reviewed_at"], &at)
	if !required || !optionals(o, map[string]*string{"disposition": &disposition, "note": &r.Note, "alg": &r.Alg, "keyId": &r.KeyID}) {
		return Review{}, false
	}
	r.State, r.Disposition = State(state), Disposition(disposition)
	var err error
	if r.Revision, err = strconv.ParseInt(string(o["revision"]), 10, 64); err != nil {
		return Review{}, false
	}
	var ok bool
	r.ReviewedAt, ok = instant(at)
	return r, ok
}

func parseTarget(raw json.RawMessage) (Target, error) {
	o, err := strictjson.ReadObject(raw)
	if err != nil {
		return Target{}, ErrMalformed
	}
	if _, isGroup := o["group_id"]; !isGroup {
		if o.Only(findingMembers...) != nil || o.Require(findingMembers...) != nil {
			return Target{}, ErrMalformed
		}
		var t Target
		if !str(o["finding_id"], &t.FindingID) || !str(o["verdict"], &t.Verdict) {
			return Target{}, ErrMalformed
		}
		return t, nil
	}
	g, err := parseGroup(o)
	if err != nil {
		return Target{}, err
	}
	return Target{Group: g}, nil
}

func parseGroup(o strictjson.Object) (Group, error) {
	if o.Only(groupMembers...) != nil || o.Require(groupMembers...) != nil {
		return Group{}, ErrMalformed
	}
	var g Group
	var by string
	if !str(o["group_id"], &g.ID) || !str(o["by"], &by) || !str(o["members_digest"], &g.Digest) ||
		json.Unmarshal(o["key"], &g.Key) != nil || g.Key == nil {
		return Group{}, ErrMalformed
	}
	g.By = By(by)
	var err error
	g.Members, err = parseMembers(o["members"])
	return g, err
}

func parseMembers(raw json.RawMessage) ([]Member, error) {
	var members []json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return nil, ErrMalformed
	}
	out := make([]Member, 0, len(members))
	for _, raw := range members {
		m, err := object(raw, findingMembers, findingMembers)
		if err != nil {
			return nil, err
		}
		var member Member
		if !str(m["finding_id"], &member.FindingID) || !str(m["verdict"], &member.Verdict) {
			return nil, ErrMalformed
		}
		out = append(out, member)
	}
	return out, nil
}

// object reads raw as one object of exactly the members names lists, every
// one of required among them.
func object(raw []byte, names, required []string) (strictjson.Object, error) {
	o, err := strictjson.ReadObject(raw)
	if err != nil || o.Only(names...) != nil || o.Require(required...) != nil {
		return nil, ErrMalformed
	}
	return o, nil
}

func str(raw json.RawMessage, out *string) bool {
	s, ok := strictjson.String(raw)
	*out = s
	return ok
}

// optionals reads each optional string member as optional reads it.
func optionals(o strictjson.Object, members map[string]*string) bool {
	for name, out := range members {
		if !optional(o, name, out) {
			return false
		}
	}
	return true
}

// optional reads the string member name when o holds it; one present and
// empty is refused, as Body never writes it.
func optional(o strictjson.Object, name string, out *string) bool {
	raw, ok := o[name]
	if !ok {
		return true
	}
	return str(raw, out) && *out != ""
}

// instant reads s as an RFC 3339 time in UTC to the second, in its one
// spelling. The form is checked before the time is parsed, so no offset
// reaches time.Parse, which looks an offset up in the local zone.
func instant(s string) (time.Time, bool) {
	const form = "dddd-dd-ddTdd:dd:ddZ"
	if len(s) != len(form) {
		return time.Time{}, false
	}
	for i := range len(form) {
		if form[i] == 'd' && (s[i] < '0' || s[i] > '9') || form[i] != 'd' && s[i] != form[i] {
			return time.Time{}, false
		}
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil && t.UTC().Format(time.RFC3339) == s
}
