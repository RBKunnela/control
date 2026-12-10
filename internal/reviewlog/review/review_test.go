package review_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/reviewlog/review"
)

var reviewedAt = time.Date(2026, 11, 2, 9, 30, 0, 0, time.UTC)

func findingReview() review.Review {
	return review.Review{Tenant: "acme", Project: "orders", Author: "alice", Revision: 1, ReviewedAt: reviewedAt,
		State:  review.StateInReview,
		Target: review.Target{FindingID: "fnd-a", Verdict: "FINDING_VERDICT_SUSPECTED"}}
}

func groupReview() review.Review {
	r := findingReview()
	key := []string{"supervise", "repeated_denial", "1"}
	r.Target = review.Target{Group: review.Group{ID: review.GroupID(review.ByRule, "acme", "orders", key), By: review.ByRule, Key: key,
		Members: []review.Member{{FindingID: "fnd-a", Verdict: "FINDING_VERDICT_CONFIRMED"}, {FindingID: "fnd-b", Verdict: "FINDING_VERDICT_SUSPECTED"}},
		Digest:  review.MembersDigest([]string{"fnd-a", "fnd-b"})}}
	return r
}

func TestABodyReadsBackAsTheReviewWritten(t *testing.T) {
	for name, r := range map[string]review.Review{"a finding": findingReview(), "a group": groupReview()} {
		r.State, r.Disposition, r.Note = review.StateClosed, review.DispositionFalsePositive, "the refund was approved by phone"
		body, err := r.Body()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := review.ParseBody(body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		again, err := got.Body()
		if err != nil || !bytes.Equal(again, body) {
			t.Errorf("%s: the body read back writes %s, %v; want %s", name, again, err, body)
		}
		if got.Target.ID() != r.Target.ID() || got.Revision != 1 || !got.ReviewedAt.Equal(reviewedAt) {
			t.Errorf("%s: read back %+v", name, got)
		}
	}
	if !strings.Contains(mustBody(t, findingReview()), `"kind":"finding-review/v1alpha1"`) {
		t.Error("the body does not name its format")
	}
}

func mustBody(t *testing.T, r review.Review) string {
	t.Helper()
	b, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestCheckRefusesAReviewOutOfForm: each case changes one member of a
// review Check takes; the bounds are tried at their edge, the last value
// taken beside the first refused.
func TestCheckRefusesAReviewOutOfForm(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*review.Review)
		ok     bool
	}{
		{"a note at its bound", func(r *review.Review) { r.Note = strings.Repeat("n", review.MaxNoteBytes) }, true},
		{"a note past its bound", func(r *review.Review) { r.Note = strings.Repeat("n", review.MaxNoteBytes+1) }, false},
		{"a note of two lines", func(r *review.Review) { r.Note = "one\ntwo" }, false},
		{"a note with a line separator", func(r *review.Review) { r.Note = "one two" }, false},
		{"a note of invalid UTF-8", func(r *review.Review) { r.Note = "\xff" }, false},
		{"an author at its bound", func(r *review.Review) { r.Author = strings.Repeat("a", review.MaxIDBytes) }, true},
		{"an author past its bound", func(r *review.Review) { r.Author = strings.Repeat("a", review.MaxIDBytes+1) }, false},
		{"no author", func(r *review.Review) { r.Author = "" }, false},
		{"a closed review with its disposition", func(r *review.Review) { r.State, r.Disposition = review.StateClosed, review.DispositionAcceptedRisk }, true},
		{"a closed review without one", func(r *review.Review) { r.State = review.StateClosed }, false},
		{"an open review with one", func(r *review.Review) { r.State, r.Disposition = review.StateOpen, review.DispositionFalsePositive }, false},
		{"a state that is none", func(r *review.Review) { r.State = "dismissed" }, false},
		{"revision 0", func(r *review.Review) { r.Revision = 0 }, false},
		{"a time between seconds", func(r *review.Review) { r.ReviewedAt = reviewedAt.Add(time.Millisecond) }, false},
		{"an unspecified verdict", func(r *review.Review) { r.Target.Verdict = "FINDING_VERDICT_UNSPECIFIED" }, false},
		{"one signer member", func(r *review.Review) { r.KeyID = "key-1" }, false},
		{"both signer members", func(r *review.Review) { r.Alg, r.KeyID = "ed25519", "key-1" }, true},
	} {
		r := findingReview()
		c.change(&r)
		if err := r.Check(); (err == nil) != c.ok {
			t.Errorf("%s: Check = %v, want ok %t", c.name, err, c.ok)
		}
	}
}

// TestAGroupReviewBindsItsMembers: a group review whose digest is not that
// of its members, which names a member the digest was not taken over, whose
// members are out of order or repeated, or whose id is not its key's, is
// refused.
func TestAGroupReviewBindsItsMembers(t *testing.T) {
	if err := groupReview().Check(); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for _, c := range []struct {
		name   string
		change func(*review.Group)
	}{
		{"the digest of fewer members", func(g *review.Group) { g.Digest = review.MembersDigest([]string{"fnd-a"}) }},
		{"a member past the digest", func(g *review.Group) {
			g.Members = append(g.Members, review.Member{FindingID: "fnd-c", Verdict: "FINDING_VERDICT_SUSPECTED"})
		}},
		{"members out of order", func(g *review.Group) { g.Members[0], g.Members[1] = g.Members[1], g.Members[0] }},
		{"a member named twice", func(g *review.Group) {
			g.Members[1].FindingID = "fnd-a"
			g.Digest = review.MembersDigest([]string{"fnd-a"})
		}},
		{"an id of another key", func(g *review.Group) { g.Key = []string{"supervise", "skipped_step", "1"} }},
		{"an id of another project", func(g *review.Group) { g.ID = review.GroupID(review.ByRule, "acme", "billing", g.Key) }},
		{"a key of the wrong length", func(g *review.Group) {
			g.Key = []string{"supervise", "repeated_denial"}
			g.ID = review.GroupID(review.ByRule, "acme", "orders", g.Key)
		}},
		{"no members", func(g *review.Group) { g.Members, g.Digest = nil, review.MembersDigest(nil) }},
	} {
		r := groupReview()
		c.change(&r.Target.Group)
		if err := r.Check(); !errors.Is(err, review.ErrMalformed) {
			t.Errorf("%s: Check = %v, want ErrMalformed", c.name, err)
		}
	}
}

func TestAGroupHoldsAtMostItsBoundOfMembers(t *testing.T) {
	for n, ok := range map[int]bool{review.MaxGroupMembers: true, review.MaxGroupMembers + 1: false} {
		r := groupReview()
		g := &r.Target.Group
		g.Members = nil
		var ids []string
		for i := range n {
			id := "fnd-" + strings.Repeat("0", 4) + string(rune('a'+i/26/26%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
			g.Members = append(g.Members, review.Member{FindingID: id, Verdict: "FINDING_VERDICT_SUSPECTED"})
			ids = append(ids, id)
		}
		g.Digest = review.MembersDigest(ids)
		if err := r.Check(); (err == nil) != ok {
			t.Errorf("%d members: Check = %v, want ok %t", n, err, ok)
		}
	}
}

func TestParseBodyRefusesAnotherSpellingOrMember(t *testing.T) {
	body := mustBody(t, findingReview())
	for name, raw := range map[string]string{
		"white space":       strings.Replace(body, `{"author"`, `{ "author"`, 1),
		"an unknown member": strings.Replace(body, `{"author":"alice"`, `{"author":"alice","extra":"x"`, 1),
		"another format":    strings.Replace(body, review.Kind, "finding-review/v1alpha2", 1),
		"an empty note":     strings.Replace(body, `"kind"`, `"note":"","kind"`, 1),
		"another time form": strings.Replace(body, "2026-11-02T09:30:00Z", "2026-11-02T10:30:00+01:00", 1),
	} {
		if _, err := review.ParseBody([]byte(raw)); err == nil {
			t.Errorf("%s: read %s", name, raw)
		}
	}
}

func TestALineCarriesTheAuthorityThatVouched(t *testing.T) {
	body := []byte(mustBody(t, findingReview()))
	line, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
	if err != nil {
		t.Fatal(err)
	}
	got, err := review.ParseLine(line[:len(line)-1])
	if err != nil || got.Authority.Kind != review.AuthorityClaim || !bytes.Equal(got.Body, body) {
		t.Fatalf("the claim's line read back as %+v, %v", got, err)
	}
	signed := findingReview()
	signed.Alg, signed.KeyID = "ed25519", "key-alice"
	signedBody := []byte(mustBody(t, signed))
	roster := review.Authority{Kind: review.AuthorityRoster, Issuer: "roster/roster-a", Subject: "alice", KeyID: "key-alice", RosterSerial: 3,
		RosterDigest: "sha256:" + strings.Repeat("ab", 32), Signature: bytes.Repeat([]byte{7}, 64)}
	line, err = review.MarshalLine(signedBody, roster)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := review.ParseLine(line[:len(line)-1]); err != nil || got.Authority.Subject != "alice" || got.Authority.RosterSerial != 3 {
		t.Fatalf("the roster's line read back as %+v, %v", got, err)
	}
	if _, err := review.ParseLine(bytes.Replace(line[:len(line)-1], []byte(`{"authority"`), []byte(`{ "authority"`), 1)); err == nil {
		t.Error("a line in another spelling was read")
	}
	for name, c := range map[string]struct {
		body []byte
		a    review.Authority
	}{
		"a claim over a signed body":          {signedBody, review.Authority{Kind: review.AuthorityClaim}},
		"a roster's over an unsigned body":    {body, roster},
		"a roster's naming another subject":   {signedBody, func() review.Authority { a := roster; a.Subject = "bob"; return a }()},
		"a roster's naming another key":       {signedBody, func() review.Authority { a := roster; a.KeyID = "key-bob"; return a }()},
		"a roster's with no signature":        {signedBody, func() review.Authority { a := roster; a.Signature = nil; return a }()},
		"an authority of a kind that is none": {body, review.Authority{Kind: "operator"}},
	} {
		if _, err := review.MarshalLine(c.body, c.a); !errors.Is(err, review.ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
}

// worstGroupReview is a signed group review of n members whose every string
// is at its bound and spelled with characters JSON escapes, under a resource
// key of the detector findings log's largest anchor, so its body and line
// are the longest a review of n members makes.
func worstGroupReview(t *testing.T, n int) review.Review {
	t.Helper()
	const anchorFields, anchorFieldBytes = 8, 256
	escaped := func(n int) string { return strings.Repeat(`"`, n) }
	r := review.Review{Tenant: escaped(review.MaxIDBytes), Project: escaped(review.MaxIDBytes - 1), Author: escaped(review.MaxIDBytes),
		Revision: 1, ReviewedAt: reviewedAt, State: review.StateClosed, Disposition: review.DispositionConfirmedIssue,
		Note: escaped(review.MaxNoteBytes), Alg: escaped(review.MaxIDBytes), KeyID: escaped(review.MaxIDBytes - 2)}
	key := []string{escaped(review.MaxIDBytes)}
	for i := range anchorFields {
		key = append(key, escaped(anchorFieldBytes-1)+strconv.Itoa(i))
	}
	g := review.Group{By: review.ByResource, Key: key, ID: review.GroupID(review.ByResource, r.Tenant, r.Project, key)}
	ids := make([]string, n)
	for i := range n {
		ids[i] = escaped(review.MaxIDBytes-5) + fmt.Sprintf("%05d", i)
		g.Members = append(g.Members, review.Member{FindingID: ids[i], Verdict: "FINDING_VERDICT_INDETERMINATE"})
	}
	g.Digest = review.MembersDigest(ids)
	r.Target = review.Target{Group: g}
	return r
}

// worstBinding is a binding of a statement past revision 1 whose every
// string is at its bound and spelled with characters JSON escapes.
var worstBinding = review.Binding{LogID: strings.Repeat(`"`, review.MaxIDBytes), RosterID: strings.Repeat(`"`, review.MaxIDBytes),
	RosterSerial: policy.MaxSerial, Base: "sha256:" + strings.Repeat("ab", 32)}

// TestAGroupAtItsBoundIsSignedWithinTheStatementBound: the longest signed
// group review of MaxGroupMembers members makes a line within MaxLineBytes,
// and the statement its operator signs, under the longest binding, is within
// the bound the operators' authenticator holds a statement to, though its
// body is past it.
func TestAGroupAtItsBoundIsSignedWithinTheStatementBound(t *testing.T) {
	r := worstGroupReview(t, review.MaxGroupMembers)
	r.Revision = policy.MaxSerial
	body, err := r.Body()
	if err != nil {
		t.Fatal(err)
	}
	line, err := review.MarshalLine(body, review.Authority{Kind: review.AuthorityRoster, Issuer: strings.Repeat(`"`, review.MaxIDBytes),
		Subject: r.Author, KeyID: r.KeyID, RosterSerial: policy.MaxSerial, RosterDigest: "sha256:" + strings.Repeat("ab", 32), Signature: bytes.Repeat([]byte{1}, 128)})
	if err != nil {
		t.Fatalf("the line of a group of %d members, every string at its bound: %v", review.MaxGroupMembers, err)
	}
	statement, err := r.Statement(worstBinding)
	if err != nil {
		t.Fatal(err)
	}
	if len(statement) > operators.MaxStatementBytes {
		t.Errorf("the statement of a group of %d members is %d bytes, past the authenticator's %d", review.MaxGroupMembers, len(statement), operators.MaxStatementBytes)
	}
	if len(body) <= operators.MaxStatementBytes {
		t.Errorf("the body is %d bytes, within %d; the case does not show the statement is what keeps a group signable", len(body), operators.MaxStatementBytes)
	}
	t.Logf("%d members: line %d of %d bytes, statement %d of %d", review.MaxGroupMembers, len(line)-1, review.MaxLineBytes, len(statement), operators.MaxStatementBytes)
}

var binding = review.Binding{LogID: "log-1", RosterID: "roster-a", RosterSerial: 3}

// TestAStatementBindsEveryMemberOfTheBody: no statement is its body or reads
// as one; a group review's holds no members, and changes when a member's
// verdict seen does, though the members' digest does not.
func TestAStatementBindsEveryMemberOfTheBody(t *testing.T) {
	f := findingReview()
	statement, err := f.Statement(binding)
	if err != nil || string(statement) == mustBody(t, f) {
		t.Errorf("a finding review's statement %s, %v; want one other than its body", statement, err)
	}
	if _, err := review.ParseBody(statement); err == nil {
		t.Error("a finding review's statement reads as a body")
	}
	g := groupReview()
	statement, err = g.Statement(binding)
	if err != nil || string(statement) == mustBody(t, g) || strings.Contains(string(statement), `"members":`) {
		t.Fatalf("a group review's statement %s, %v; want one without its members", statement, err)
	}
	changed := groupReview()
	changed.Target.Group.Members[1].Verdict = "FINDING_VERDICT_CONFIRMED"
	again, err := changed.Statement(binding)
	if err != nil || bytes.Equal(again, statement) {
		t.Errorf("a member's verdict changed and the statement did not: %s, %v", again, err)
	}
	if _, err := review.ParseBody(statement); err == nil {
		t.Error("a group review's statement reads as a body")
	}
}

// TestAStatementBindsItsLogRosterSerialAndBase: a statement past revision 1
// is spelled as written here, and each of the log id, the roster id, the
// serial and the base changed changes it; a binding out of form is refused.
func TestAStatementBindsItsLogRosterSerialAndBase(t *testing.T) {
	r := findingReview()
	r.Revision = 2
	b := binding
	b.Base = "sha256:" + strings.Repeat("cd", 32)
	statement, err := r.Statement(b)
	want := `{"author":"alice","base_digest":"sha256:` + strings.Repeat("cd", 32) + `","kind":"finding-review/v1alpha1","log_id":"log-1",` +
		`"project_id":"orders","reviewed_at":"2026-11-02T09:30:00Z","revision":2,"roster_id":"roster-a","roster_serial":3,"state":"in_review",` +
		`"target":{"finding_id":"fnd-a","verdict":"FINDING_VERDICT_SUSPECTED"},"tenant_id":"acme"}`
	if err != nil || string(statement) != want {
		t.Fatalf("the statement is %s, %v; want %s", statement, err, want)
	}
	for name, edit := range map[string]func(*review.Binding){
		"another log":    func(b *review.Binding) { b.LogID = "log-2" },
		"another roster": func(b *review.Binding) { b.RosterID = "roster-b" },
		"another serial": func(b *review.Binding) { b.RosterSerial = 2 },
		"another base":   func(b *review.Binding) { b.Base = "sha256:" + strings.Repeat("ce", 32) },
	} {
		other := b
		edit(&other)
		if again, err := r.Statement(other); err != nil || bytes.Equal(again, statement) {
			t.Errorf("%s: the statement %s, %v; want another", name, again, err)
		}
	}
	first := findingReview()
	for name, c := range map[string]struct {
		r    review.Review
		edit func(*review.Binding)
	}{
		"a base for revision 1":         {first, func(b *review.Binding) { b.Base = "sha256:" + strings.Repeat("cd", 32) }},
		"no base for revision 2":        {r, func(b *review.Binding) { b.Base = "" }},
		"a base that is no digest":      {r, func(b *review.Binding) { b.Base = "sha256:cd" }},
		"no log id":                     {first, func(b *review.Binding) { b.LogID = "" }},
		"no roster id":                  {first, func(b *review.Binding) { b.RosterID = "" }},
		"a log id past its bound":       {first, func(b *review.Binding) { b.LogID = strings.Repeat("l", review.MaxIDBytes+1) }},
		"serial 0":                      {first, func(b *review.Binding) { b.RosterSerial = 0 }},
		"a serial past the largest one": {first, func(b *review.Binding) { b.RosterSerial = policy.MaxSerial + 1 }},
	} {
		other := binding
		if c.r.Revision > 1 {
			other = b
		}
		c.edit(&other)
		if _, err := c.r.Statement(other); !errors.Is(err, review.ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
	if _, err := first.Statement(binding); err != nil {
		t.Errorf("revision 1 with no base: %v", err)
	}
}

// TestALineReadsWithItsDigest: a line read carries the SHA-256 over the
// line's domain and the line, each after its length as eight big-endian
// bytes, and two lines have two digests.
func TestALineReadsWithItsDigest(t *testing.T) {
	want := func(line []byte) string {
		h := sha256.New()
		for _, p := range [][]byte{[]byte("finding-review-line:1"), line} {
			var n [8]byte
			binary.BigEndian.PutUint64(n[:], uint64(len(p)))
			h.Write(n[:])
			h.Write(p)
		}
		return "sha256:" + hex.EncodeToString(h.Sum(nil))
	}
	var seen []string
	for _, state := range []review.State{review.StateOpen, review.StateInReview} {
		r := findingReview()
		r.State = state
		line, err := review.MarshalLine([]byte(mustBody(t, r)), review.Authority{Kind: review.AuthorityClaim})
		if err != nil {
			t.Fatal(err)
		}
		got, err := review.ParseLine(line[:len(line)-1])
		if err != nil || got.Digest != want(line[:len(line)-1]) || review.LineDigest(line[:len(line)-1]) != got.Digest {
			t.Fatalf("the line of %s read with digest %q, %v; want %q", state, got.Digest, err, want(line[:len(line)-1]))
		}
		seen = append(seen, got.Digest)
	}
	if seen[0] == seen[1] {
		t.Error("two lines have one digest")
	}
}
