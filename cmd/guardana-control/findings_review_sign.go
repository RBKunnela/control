package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/guardana/control/internal/operators"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
	"github.com/guardana/control/internal/reviewlog/review"
	"github.com/guardana/control/internal/trust"
)

// sign is r's log line: under a claim when the flags name an author, and
// otherwise with the operator key's signature over r's statement under the
// review act, bound to place's log and base and to the roster read, once the
// roster port authenticated the signature and permitted the act over r's
// tenant and project under that same roster. A refusal or an unavailable
// answer writes nothing.
func (a findingsReviewArgs) sign(ctx context.Context, r review.Review, place review.Binding, stderr io.Writer) ([]byte, error) {
	if a.key == "" {
		body, err := r.Body()
		if err != nil {
			return nil, errors.New("refused: the review is not one the format carries")
		}
		return review.MarshalLine(body, review.Authority{Kind: review.AuthorityClaim})
	}
	key, err := policykey.ReadPrivate(a.key)
	if err != nil {
		return nil, fmt.Errorf("--key: %w", err)
	}
	defer clear(key)
	pub := publicHalf(key)
	doc, err := readRosterAt(a.roster, a.rootKey, &rosterNote{w: stderr, command: findingsReviewName}, time.Now())
	if err != nil {
		return nil, err
	}
	r.Alg, r.KeyID = "ed25519", policykey.KeyID(pub)
	if r.Author = operatorOf(doc, r.KeyID); r.Author == "" {
		return nil, fmt.Errorf("refused: --key %s is no operator's key in roster %s", r.KeyID, oneLine(doc.ID()))
	}
	place.RosterID, place.RosterSerial = doc.ID(), doc.Serial()
	body, statement, err := signedForms(r, place)
	if err != nil {
		return nil, err
	}
	sig, err := bundle.SignBytesAs(operators.ReviewPayloadType, statement, key)
	if err != nil {
		return nil, fmt.Errorf("--key: %w", err)
	}
	env := trust.Envelope{PayloadType: operators.ReviewPayloadType, Payload: statement,
		Signatures: []policy.StatementSignature{{KeyID: r.KeyID, Signature: sig}}}
	perm, err := a.permit(ctx, doc.ID(), env, r)
	if err != nil {
		return nil, err
	}
	if perm.Issuer() != operatorsIssuer(doc.ID()) || perm.RosterSerial() != doc.Serial() || perm.RosterDigest() != doc.Digest() {
		return nil, fmt.Errorf("refused, nothing written: the review was signed under roster %s serial %d, and the roster port judged it under "+
			"%s serial %d; the roster file changed while it was read", oneLine(doc.ID()), doc.Serial(), oneLine(perm.Issuer()), perm.RosterSerial())
	}
	return review.MarshalLine(body, review.Authority{Kind: review.AuthorityRoster, Issuer: perm.Issuer(), Subject: perm.Subject(),
		KeyID: perm.KeyID(), RosterSerial: perm.RosterSerial(), RosterDigest: perm.RosterDigest(), Signature: sig})
}

// operatorOf is the operator doc names for the key keyID, and empty when it
// names that key for no operator.
func operatorOf(doc trust.Document, keyID string) string {
	for _, k := range doc.Keys() {
		if k.ID() == keyID && k.Role() == trust.RoleOperator {
			return k.Subject()
		}
	}
	return ""
}

// signedForms is r's body, which the log holds, and its statement under b,
// which its operator signs.
func signedForms(r review.Review, b review.Binding) ([]byte, []byte, error) {
	body, err := r.Body()
	if err != nil {
		return nil, nil, errors.New("refused: the review is not one the format carries")
	}
	statement, err := r.Statement(b)
	if err != nil {
		return nil, nil, errors.New("refused: the review is not one the format carries")
	}
	return body, statement, nil
}

// permit asks the roster port, over the roster the flags name, who signed
// env under the review act and whether that operator may review r's tenant
// and project, and refuses unless the answer is a permission for r's author.
func (a findingsReviewArgs) permit(ctx context.Context, rosterID string, env trust.Envelope, r review.Review) (operators.Permission, error) {
	root, err := readPublicKey("--root-key", a.rootKey)
	if err != nil {
		return operators.Permission{}, err
	}
	roster, err := openRoster(ctx, trust.Config{Kind: trust.KindFile, Root: root, RosterID: rosterID, Path: a.roster,
		FloorDir: a.flr, Clock: time.Now})
	if err != nil {
		return operators.Permission{}, fmt.Errorf("--roster %s: %w", a.roster, err)
	}
	authn, err := operators.NewAuthenticator("", roster, operators.Bounds{})
	if err != nil {
		return operators.Permission{}, err
	}
	authz, err := operators.NewAuthorizer("", roster, operators.Bounds{})
	if err != nil {
		return operators.Permission{}, err
	}
	who := authn.Authenticate(ctx, operators.ActReview, env)
	if who.State() != operators.AuthAuthenticated {
		return operators.Permission{}, fmt.Errorf("refused, nothing written: the review's signature was not authenticated: %s", causeText(who.Cause()))
	}
	perm := authz.Authorize(ctx, who, operators.Request{Act: operators.ActReview, Tenant: r.Tenant, Project: r.Project})
	switch {
	case perm.State() != operators.PermPermitted:
		return operators.Permission{}, fmt.Errorf("refused, nothing written: %s may not review tenant %s project %s: %s",
			oneLine(who.Subject()), r.Tenant, r.Project, causeText(perm.Cause()))
	case perm.Subject() != r.Author || perm.KeyID() != r.KeyID:
		return operators.Permission{}, errors.New("refused, nothing written: the permission is of another operator than the review names")
	}
	return perm, nil
}

// causeText names a cause, and says so when there is none to name.
func causeText(c operators.Cause) string {
	if c == operators.CauseNone {
		return "no cause given"
	}
	return string(c)
}

// signatureCheck is what a read judges a review's stored signature and its
// operator's grant against: the roster the flags name, verified under the
// root key, asked through a roster port over that file, or none.
type signatureCheck struct {
	roster *trust.Document
	authn  operators.Authenticator
	authz  operators.Authorizer
}

// verdict says who vouched for l's author and whether that holds now under
// the roster given, l bound to its place in its log, and false for a
// signature or a grant that roster does not uphold, or a line written under
// a later serial than it, which it cannot judge. A claim is labelled
// unauthenticated, and a signature with no roster given is shown signed and
// not verified; neither is shown authenticated.
func (c signatureCheck) verdict(ctx context.Context, l review.Line, place review.Binding) (string, bool) {
	a := l.Authority
	if a.Kind != review.AuthorityRoster {
		return authorText(l), true
	}
	if c.roster == nil {
		return oneLine(a.Subject) + ", signed, not verified now: key " + a.KeyID + " under " + oneLine(a.Issuer) +
			" (signed saying serial " + strconv.FormatInt(a.RosterSerial, 10) + "); give --roster, --root-key and --roster-floor to verify it", true
	}
	if why := c.refusal(ctx, l, place); why != "" {
		return oneLine(a.Subject) + ", not authenticated: " + why, false
	}
	r := l.Review
	return oneLine(a.Subject) + ", authenticated now: the signature verifies under " + oneLine(a.Issuer) + ", key " + a.KeyID +
		", and the grant permits the review act over tenant " + oneLine(r.Tenant) + " project " + oneLine(r.Project) +
		"; signed saying serial " + strconv.FormatInt(a.RosterSerial, 10) + ", judged now under serial " + strconv.FormatInt(c.roster.Serial(), 10), true
}

// refusal is why the roster given does not uphold l, and empty when it
// does: l is of that roster, of its serial or an earlier one, and of its
// digest at its serial; its signature verifies under the review act over its
// statement, rebuilt from the line and place, for a key the roster names as
// its subject's; and that operator's grant permits the review act over its
// tenant and project now.
func (c signatureCheck) refusal(ctx context.Context, l review.Line, place review.Binding) string {
	a, doc := l.Authority, c.roster
	issuer := operatorsIssuer(doc.ID())
	switch {
	case a.Issuer != issuer:
		return "signed under " + oneLine(a.Issuer) + ", and the roster given is " + oneLine(issuer)
	case a.RosterSerial > doc.Serial():
		return "written under serial " + strconv.FormatInt(a.RosterSerial, 10) + ", and the roster given is serial " +
			strconv.FormatInt(doc.Serial(), 10) + ": it is not verifiable against an earlier roster"
	case a.RosterSerial == doc.Serial() && a.RosterDigest != doc.Digest():
		return "the line names serial " + strconv.FormatInt(a.RosterSerial, 10) + " of digest " + a.RosterDigest +
			", and the roster given of that serial is " + doc.Digest()
	}
	place.RosterID, place.RosterSerial = doc.ID(), a.RosterSerial
	statement, err := l.Review.Statement(place)
	if err != nil {
		return "its statement is not one the format makes"
	}
	env := trust.Envelope{PayloadType: operators.ReviewPayloadType, Payload: statement,
		Signatures: []policy.StatementSignature{{KeyID: a.KeyID, Signature: a.Signature}}}
	who := c.authn.Authenticate(ctx, operators.ActReview, env)
	if why := c.authenticated(who, a); why != "" {
		return why
	}
	r := l.Review
	perm := c.authz.Authorize(ctx, who, operators.Request{Act: operators.ActReview, Tenant: r.Tenant, Project: r.Project})
	switch {
	case perm.State() != operators.PermPermitted:
		return oneLine(a.Subject) + " may not review tenant " + oneLine(r.Tenant) + " project " + oneLine(r.Project) + " under serial " +
			strconv.FormatInt(doc.Serial(), 10) + ": " + causeText(perm.Cause())
	case perm.RosterDigest() != doc.Digest():
		return "the roster port judged the grant under another roster than the one given; the roster file changed while it was read"
	}
	return ""
}

// authenticated is why who is no authentication of a's subject and key by
// the roster given, and empty when it is.
func (c signatureCheck) authenticated(who operators.Authentication, a review.Authority) string {
	doc := c.roster
	switch {
	case who.State() != operators.AuthAuthenticated && who.Cause() == operators.CauseUnknownKey:
		return "roster " + oneLine(doc.ID()) + " names no key " + a.KeyID
	case who.State() != operators.AuthAuthenticated && who.Cause() == operators.CauseRole:
		return "roster " + oneLine(doc.ID()) + " names key " + a.KeyID + " for another than operator " + oneLine(a.Subject)
	case who.State() != operators.AuthAuthenticated && who.Cause() == operators.CauseSignature:
		return "the signature does not verify under key " + a.KeyID
	case who.State() != operators.AuthAuthenticated:
		return "the roster given did not authenticate the signature: " + causeText(who.Cause())
	case who.Subject() != a.Subject || who.KeyID() != a.KeyID:
		return "roster " + oneLine(doc.ID()) + " names key " + a.KeyID + " for another than operator " + oneLine(a.Subject)
	case who.RosterDigest() != doc.Digest():
		return "the roster port authenticated the signature under another roster than the one given; the roster file changed while it was read"
	}
	return ""
}

// operatorsIssuer is a roster's id as an operator's authentication names its
// issuer.
func operatorsIssuer(rosterID string) string { return "roster/" + rosterID }
