package review

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
)

// By is what findings are grouped by. It is a closed set.
type By string

// The keys a group may be formed by. A finding's key under each is:
//   - procedure: the procedure's id and version, for a finding that names one;
//   - rule: its detector's id, and the rule's id and version;
//   - detector: its detector's id;
//   - run: the run it names, for a finding that names one;
//   - resource: its detector's id and the fields of its anchor, for a finding
//     anchored within its run.
//
// A finding of no detector is the built-in detector's. A finding without
// its key's part is grouped nowhere, and counted.
const (
	ByProcedure By = "procedure"
	ByRule      By = "rule"
	ByDetector  By = "detector"
	ByRun       By = "run"
	ByResource  By = "resource"
)

// ParseBy reads a key's name, and false for one that is none.
func ParseBy(s string) (By, bool) {
	b := By(s)
	switch b {
	case ByProcedure, ByRule, ByDetector, ByRun, ByResource:
		return b, true
	}
	return "", false
}

// The domains of a group's id, of its members' digest and of the digest a
// statement takes over its members as seen, apart from each other and from
// every other SHA-256 the product takes.
const (
	groupDomain   = "finding-group:1"
	membersDomain = "finding-group-members:1"
	seenDomain    = "finding-group-members-seen:1"
)

// BuiltinDetector is the id of the detector the product carries, which a
// finding naming no detector is of. It is internal/detector's Builtin,
// spelled here so the grouping reaches no code that judges a signature.
const BuiltinDetector = "supervise"

// ErrCrossProject is a finding of another tenant or project than the
// grouping's: findings are grouped within one project only.
var ErrCrossProject = errors.New("review: a finding of another tenant or project than the grouping's")

// Group is a group of findings: what formed it, its key, its members in
// order of their finding ids, each with the latest verdict the findings
// grouped gave it, and the digest over their finding ids.
type Group struct {
	ID      string
	By      By
	Key     []string
	Members []Member
	Digest  string
}

// GroupID is the id of the group of tenant and project formed by by under
// key: "grp-" and the first 32 lowercase hex digits of SHA-256 over its
// domain, by, the tenant, the project and the key's parts, each after its
// length as eight big-endian bytes. It names the group whatever its members,
// so the revisions of one group's reviews are counted under one id.
func GroupID(by By, tenant, project string, key []string) string {
	sum := hashParts(append([]string{groupDomain, string(by), tenant, project}, key...))
	return "grp-" + hex.EncodeToString(sum[:16])
}

// MembersDigest is "sha256:" and the hex SHA-256 over its domain and the
// finding ids in order, each after its length as eight big-endian bytes.
// The ids are sorted and repeats dropped first, so one set of members has
// one digest.
func MembersDigest(findingIDs []string) string {
	ids := slices.Clone(findingIDs)
	slices.Sort(ids)
	sum := hashParts(append([]string{membersDomain}, slices.Compact(ids)...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hashParts(parts []string) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// keyHolds reports whether key is one by forms: as many parts as by gives,
// or at least two for resource, none empty.
func keyHolds(by By, key []string) bool {
	if _, ok := ParseBy(string(by)); !ok || slices.Contains(key, "") {
		return false
	}
	switch by {
	case ByProcedure:
		return len(key) == 2
	case ByRule:
		return len(key) == 3
	case ByResource:
		return len(key) >= 2
	}
	return len(key) == 1
}

// KeyOf is the key of f under by, and false for a finding without its
// key's part.
func KeyOf(by By, f *findingv1alpha1.FindingRecord) ([]string, bool) {
	det := f.GetDetector().GetDetectorId()
	if det == "" {
		det = BuiltinDetector
	}
	var key []string
	switch by {
	case ByProcedure:
		key = []string{f.GetProcedure().GetProcedureId(), f.GetProcedure().GetVersion()}
	case ByRule:
		key = []string{det, f.GetFinding().GetRuleId(), f.GetFinding().GetRuleVersion()}
	case ByDetector:
		key = []string{det}
	case ByRun:
		key = []string{f.GetFinding().GetRunId()}
	case ByResource:
		key = append([]string{det}, f.GetAnchor()...)
	}
	return key, keyHolds(by, key)
}

// Grouping is what GroupFindings formed: the groups in order of their ids,
// and how many findings had no key to be grouped by.
type Grouping struct {
	Groups    []Group
	Ungrouped int
}

// GroupFindings groups the findings of tenant and project by by. A finding
// id is one occurrence however many records carry it: the last record of an
// id, in the order given, gives its verdict and its key, so a finding
// delivered again is never a second member. A record of another tenant or
// project refuses the whole grouping as ErrCrossProject, and a by that is
// none, or a record whose verdict is none, as ErrMalformed.
func GroupFindings(by By, tenant, project string, records []*findingv1alpha1.FindingRecord) (Grouping, error) {
	if _, ok := ParseBy(string(by)); !ok {
		return Grouping{}, ErrMalformed
	}
	order, last, err := lastOfEach(tenant, project, records)
	if err != nil {
		return Grouping{}, err
	}
	groups := map[string]*Group{}
	var out Grouping
	for _, id := range order {
		f := last[id]
		verdict, ok := VerdictName(f.GetFinding().GetVerdict())
		if !ok || !boundID(id) {
			return Grouping{}, ErrMalformed
		}
		key, ok := KeyOf(by, f)
		if !ok {
			out.Ungrouped++
			continue
		}
		gid := GroupID(by, tenant, project, key)
		g := groups[gid]
		if g == nil {
			g = &Group{ID: gid, By: by, Key: key}
			groups[gid] = g
		}
		g.Members = append(g.Members, Member{FindingID: id, Verdict: verdict})
	}
	for _, g := range groups {
		slices.SortFunc(g.Members, func(a, b Member) int { return strings.Compare(a.FindingID, b.FindingID) })
		ids := make([]string, len(g.Members))
		for i, m := range g.Members {
			ids[i] = m.FindingID
		}
		g.Digest = MembersDigest(ids)
		out.Groups = append(out.Groups, *g)
	}
	slices.SortFunc(out.Groups, func(a, b Group) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// lastOfEach is the finding ids of records in the order each first comes,
// and the last record of each, refusing a record of another tenant or
// project as ErrCrossProject.
func lastOfEach(tenant, project string, records []*findingv1alpha1.FindingRecord) ([]string, map[string]*findingv1alpha1.FindingRecord, error) {
	last := map[string]*findingv1alpha1.FindingRecord{}
	var order []string
	for _, f := range records {
		if f.GetTenantId() != tenant || f.GetProjectId() != project {
			return nil, nil, ErrCrossProject
		}
		id := f.GetFinding().GetFindingId()
		if _, seen := last[id]; !seen {
			order = append(order, id)
		}
		last[id] = f
	}
	return order, last, nil
}
