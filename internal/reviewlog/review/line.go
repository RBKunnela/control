package review

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/strictjson"
)

// AuthorityKind is what vouches for a review's author. It is a closed set.
type AuthorityKind string

// The kinds of authority.
const (
	// AuthorityClaim vouches for nothing: the author is what whoever wrote
	// the review said, unauthenticated.
	AuthorityClaim AuthorityKind = "claim"
	// AuthorityRoster is an operator a trust roster names, whose key signed
	// the review's statement under the review act and whose grant permitted
	// it over the review's tenant and project when it was written.
	AuthorityRoster AuthorityKind = "roster"
)

// Authority is what vouched for a review's author when it was written. A
// roster's carries the issuer, subject, key id and roster of the permission
// and the signature over the statement, so the review can be verified again;
// the log line holding it is no proof by itself that it was.
type Authority struct {
	Kind                   AuthorityKind
	Issuer, Subject, KeyID string
	RosterSerial           int64
	RosterDigest           string
	Signature              []byte
}

// Line is one line of a reviews log: a review's body as written, the review
// read from it, the authority that vouched for its author and the line's
// digest, as LineDigest takes it.
type Line struct {
	Body      []byte
	Review    Review
	Authority Authority
	Digest    string
}

// lineDomain is the domain of a line's digest, apart from every other
// SHA-256 the product takes.
const lineDomain = "finding-review-line:1"

// LineDigest is "sha256:" and the hex SHA-256 over its domain and line, a
// line of a reviews log without its newline, each after its length as eight
// big-endian bytes. The statement of a review past revision 1 binds the
// digest of its target's line before it.
func LineDigest(line []byte) string {
	sum := hashParts([]string{lineDomain, string(line)})
	return "sha256:" + hex.EncodeToString(sum[:])
}

// MaxLineBytes bounds a line of a reviews log before its newline: a group
// review of MaxGroupMembers members, every identifier at its bound, fits
// within it.
const MaxLineBytes = 256 << 10

var (
	lineMembers      = []string{"review", "authority"}
	claimMembers     = []string{"kind"}
	rosterMembers    = []string{"kind", "issuer", "subject", "key_id", "roster_serial", "roster_digest", "signature"}
	signatureMaxSize = 128
)

// MarshalLine is the log line of a review's body under a, its newline
// included, refused as ErrMalformed when Check refuses a over the body.
func MarshalLine(body []byte, a Authority) ([]byte, error) {
	r, err := ParseBody(body)
	if err != nil {
		return nil, err
	}
	if err := a.check(r); err != nil {
		return nil, err
	}
	m := map[string]any{"kind": string(a.Kind)}
	if a.Kind == AuthorityRoster {
		m = map[string]any{"kind": string(a.Kind), "issuer": a.Issuer, "subject": a.Subject, "key_id": a.KeyID,
			"roster_serial": a.RosterSerial, "roster_digest": a.RosterDigest, "signature": base64.StdEncoding.EncodeToString(a.Signature)}
	}
	auth, err := canon.Canonicalize(m)
	if err != nil {
		return nil, ErrMalformed
	}
	var b bytes.Buffer
	b.WriteString(`{"authority":`)
	b.Write(auth)
	b.WriteString(`,"review":`)
	b.Write(body)
	b.WriteString("}\n")
	if b.Len()-1 > MaxLineBytes {
		return nil, ErrMalformed
	}
	return b.Bytes(), nil
}

// check refuses an authority that cannot vouch for r: a claim over a body
// that carries signer members, and a roster's that does not name r's author
// as its subject and r's key id as its own, or whose other members are not
// in their form.
func (a Authority) check(r Review) error {
	switch a.Kind {
	case AuthorityClaim:
		if r.KeyID != "" {
			return ErrMalformed
		}
		return nil
	case AuthorityRoster:
		return a.checkRoster(r)
	}
	return ErrMalformed
}

func (a Authority) checkRoster(r Review) error {
	switch {
	case r.KeyID == "" || a.Subject != r.Author || a.KeyID != r.KeyID:
		return ErrMalformed
	case !boundID(a.Issuer) || a.RosterSerial < 1 || a.RosterSerial > policy.MaxSerial || !canon.ValidDigest(a.RosterDigest):
		return ErrMalformed
	case len(a.Signature) == 0 || len(a.Signature) > signatureMaxSize:
		return ErrMalformed
	}
	return nil
}

// ParseLine reads one line of a reviews log, its newline excluded: an object
// of the review's body, as ParseBody reads it, and the authority that
// vouched for its author, spelled as MarshalLine writes them.
func ParseLine(line []byte) (Line, error) {
	if len(line) > MaxLineBytes {
		return Line{}, ErrMalformed
	}
	o, err := object(line, lineMembers, lineMembers)
	if err != nil {
		return Line{}, err
	}
	body := []byte(o["review"])
	r, err := ParseBody(body)
	if err != nil {
		return Line{}, err
	}
	a, err := parseAuthority(o["authority"])
	if err != nil {
		return Line{}, err
	}
	again, err := MarshalLine(body, a)
	if err != nil || !bytes.Equal(again[:len(again)-1], line) {
		return Line{}, ErrMalformed
	}
	return Line{Body: bytes.Clone(body), Review: r, Authority: a, Digest: LineDigest(line)}, nil
}

func parseAuthority(raw json.RawMessage) (Authority, error) {
	o, err := strictjson.ReadObject(raw)
	if err != nil {
		return Authority{}, ErrMalformed
	}
	var kind string
	if !str(o["kind"], &kind) {
		return Authority{}, ErrMalformed
	}
	a := Authority{Kind: AuthorityKind(kind)}
	if a.Kind != AuthorityRoster {
		if o.Only(claimMembers...) != nil {
			return Authority{}, ErrMalformed
		}
		return a, nil
	}
	return parseRoster(o, a)
}

func parseRoster(o strictjson.Object, a Authority) (Authority, error) {
	if o.Only(rosterMembers...) != nil || o.Require(rosterMembers...) != nil {
		return Authority{}, ErrMalformed
	}
	var err error
	var sig string
	if !str(o["issuer"], &a.Issuer) || !str(o["subject"], &a.Subject) || !str(o["key_id"], &a.KeyID) ||
		!str(o["roster_digest"], &a.RosterDigest) || !str(o["signature"], &sig) {
		return Authority{}, ErrMalformed
	}
	if a.RosterSerial, err = strconv.ParseInt(string(o["roster_serial"]), 10, 64); err != nil {
		return Authority{}, ErrMalformed
	}
	if a.Signature, err = base64.StdEncoding.Strict().DecodeString(sig); err != nil || base64.StdEncoding.EncodeToString(a.Signature) != sig {
		return Authority{}, ErrMalformed
	}
	return a, nil
}
