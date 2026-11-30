package pause

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/pkg/contract"
)

// SignedVersion is the version of a pause file an operator signs: a DSSE
// envelope of PayloadType over a body that names the signing key, the
// plane's id, tenant and project, the pause file, a serial and the entries.
const SignedVersion = "4"

// upgradeVersion is the signed version before the plane's id. A plane
// refuses it; ReadSignedV3 reads it for Resign alone, which signs its
// entries again as SignedVersion.
const upgradeVersion = "3"

// PayloadType is the DSSE payload type a pause document is signed under,
// operators.PausePayloadType; this package links no operator port, and a
// test holds the two equal.
const PayloadType = "application/vnd.agent-pause+json"

// MaxSignedBodyBytes bounds a signed document's body at the operator
// authenticator's bound on any statement, which a test holds it to.
const MaxSignedBodyBytes = 20480

// maxUpgradeBodyBytes bounds a version upgradeVersion body: the bound it was
// signed under, which leaves room for its plane_id below MaxSignedBodyBytes.
const maxUpgradeBodyBytes = 16384

// signedAlg is the one algorithm a signed body names: an operator key's.
const signedAlg = "ed25519"

// signedMembers is every member of a signed body, each required, and
// upgradeMembers every member of a version upgradeVersion body.
var (
	signedMembers  = []string{"alg", "entries", "file", "keyId", "plane_id", "project", "schema_version", "serial", "tenant"}
	upgradeMembers = []string{"alg", "entries", "file", "keyId", "project", "schema_version", "serial", "tenant"}
)

// Header is what a signed pause document says besides its entries: the key
// that signed it, the plane it was signed for, the tenant and project it
// pauses in, the pause file it was signed for, as an absolute and clean path,
// and its serial, which only ever rises. PlaneID and File together bind a
// document to one plane's file: a copy into another plane's of the same
// tenant and project is refused, whether the two share the path or not.
type Header struct {
	KeyID           string
	PlaneID         string
	Tenant, Project string
	File            string
	Serial          int64
}

// MaxFilePathBytes bounds the pause file's path a signed body names.
const MaxFilePathBytes = 1024

// BindingOf is the path a signed document names for the pause file at path:
// absolute and clean, with every link on the way to its directory resolved,
// so a writer and a plane that spell the one file two ways bind it alike.
func BindingOf(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: the pause file's path: %w", ErrMalformed, err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", fmt.Errorf("the pause file's directory: %w", missing(err))
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

// SignedDocument is a signed pause document as its body holds it, judged by
// nothing yet: its digest is over the body as signed.
type SignedDocument struct {
	Header
	Document
	Digest string
}

// Signer is an operator key a writer signs with: its id, a function that
// signs a body under a payload type, and Accept, which judges the signed file
// the write starts from before anything in it is signed again: without it, a
// writer holding no roster key could put entries in the file for the next
// signed write to sign as its own.
type Signer struct {
	KeyID  string
	Sign   func(payloadType string, body []byte) ([]byte, error)
	Accept func(Signed) error
}

// file is a pause file as read: its document, for an unsigned one the
// tenant and project it names, and for a signed one the envelope and its
// body's header. unsigned says the file is an unsigned document, read or
// refused.
type file struct {
	doc      Document
	tenancy  Tenancy
	signed   *Signed
	unsigned bool
}

// Signed is a signed file as read: its envelope, and its body as ParseSigned
// read it. Nothing in it is judged.
type Signed struct {
	Envelope policy.StatementEnvelope
	Body     SignedDocument
}

// decodeFile reads raw as a pause file a plane reads: one object naming a
// schema_version is read with Parse, and one naming a payloadType is a
// signed envelope, whose body is read with ParseSigned. The envelope's
// signature is not checked here.
func decodeFile(raw []byte) (file, error) {
	if len(raw) > MaxFileBytes {
		return file{}, fmt.Errorf("%w: %d bytes, the bound is %d", ErrTooLarge, len(raw), MaxFileBytes)
	}
	top, err := members(raw, true)
	if err != nil {
		return file{}, malformed("%v", err)
	}
	if _, signed := top["payloadType"]; !signed {
		u, err := Parse(raw)
		return file{doc: u.Document, tenancy: u.Tenancy, unsigned: true}, err
	}
	f, err := decodeSigned(raw, SignedVersion)
	if err != nil {
		return file{}, err
	}
	return file{doc: f.Body.Document, signed: &f}, nil
}

// ReadSignedV3 reads raw as a signed pause file of version 3, which names no
// plane, with every check decodeFile makes of a signed file but the version;
// its PlaneID is empty. Nothing but Resign takes what it reads: a plane
// refuses the version.
func ReadSignedV3(raw []byte) (Signed, error) {
	if len(raw) > MaxFileBytes {
		return Signed{}, fmt.Errorf("%w: %d bytes, the bound is %d", ErrTooLarge, len(raw), MaxFileBytes)
	}
	top, err := members(raw, true)
	if err != nil {
		return Signed{}, malformed("%v", err)
	}
	if _, signed := top["payloadType"]; !signed {
		return Signed{}, ErrUnsigned
	}
	return decodeSigned(raw, upgradeVersion)
}

// decodeSigned reads raw as one signed envelope of PayloadType under one
// signature, whose body is of version and names the signature's key. The
// signature is not checked here.
func decodeSigned(raw []byte, version string) (Signed, error) {
	env, err := parseEnvelope(raw)
	if err != nil {
		return Signed{}, malformed("the envelope: %v", err)
	}
	switch {
	case env.PayloadType != PayloadType:
		return Signed{}, malformed("the envelope's payload type is not %s", PayloadType)
	case len(env.Signatures) != 1:
		return Signed{}, malformed("the envelope holds %d signatures, not one", len(env.Signatures))
	}
	body, err := parseSigned(env.Payload, version)
	if err != nil {
		return Signed{}, err
	}
	if body.KeyID != env.Signatures[0].KeyID {
		return Signed{}, malformed("the body names key %s and the signature key %s", body.KeyID, bounded(env.Signatures[0].KeyID))
	}
	return Signed{Envelope: env, Body: body}, nil
}

// ParseSigned reads a signed pause body strictly: at most MaxSignedBodyBytes,
// its own canonical JSON, every member of the format and no other,
// schema_version SignedVersion, alg ed25519, a key id, the tenant and the
// project within the identifier rule, a plane id within the contract's, the
// file, a serial from 1 to policy.MaxSerial, and entries by the rules of an
// unsigned file. A version upgradeVersion body is ErrVersion naming the
// command that signs it again.
func ParseSigned(body []byte) (SignedDocument, error) {
	return parseSigned(body, SignedVersion)
}

// parseSigned is ParseSigned of a body of version, SignedVersion or
// upgradeVersion; an upgradeVersion body names no plane.
func parseSigned(body []byte, version string) (SignedDocument, error) {
	bound := MaxSignedBodyBytes
	if version == upgradeVersion {
		bound = maxUpgradeBodyBytes
	}
	if len(body) > bound {
		return SignedDocument{}, fmt.Errorf("%w: a signed body of %d bytes, the bound is %d", ErrTooLarge, len(body), bound)
	}
	top, err := signedTop(body, version)
	if err != nil {
		return SignedDocument{}, err
	}
	s := SignedDocument{Digest: digestOf(body)}
	if s.Header, err = readHeader(top, version == SignedVersion); err != nil {
		return SignedDocument{}, err
	}
	list, err := member(top, "entries", array)
	if err != nil {
		return SignedDocument{}, malformed("%v", err)
	}
	if len(list) > MaxEntries {
		return SignedDocument{}, malformed("%d entries, the bound is %d", len(list), MaxEntries)
	}
	if s.Document, err = parseEntries(list, SchemaVersion); err != nil {
		return SignedDocument{}, err
	}
	if err := s.Check(); err != nil {
		return SignedDocument{}, err
	}
	return s, nil
}

// signedTop is the members of a body of version in its canonical form, each
// one a body of that version holds and no other.
func signedTop(body []byte, version string) (map[string]json.RawMessage, error) {
	canonical, err := canon.CanonicalizeJSON(body)
	if err != nil || !bytes.Equal(canonical, body) {
		return nil, malformed("the signed body is not its own canonical form")
	}
	top, err := members(body, true)
	if err != nil {
		return nil, malformed("%v", err)
	}
	if err := checkVersion(top, version); err != nil {
		return nil, err
	}
	names := signedMembers
	if version == upgradeVersion {
		names = upgradeMembers
	}
	if err := only(top, names...); err != nil {
		return nil, malformed("%v", err)
	}
	return top, nil
}

// checkVersion refuses a signed body whose schema_version is not want. A
// plane's read of a version upgradeVersion body names the command that
// signs its entries again: an operator's file that stops pausing calls the
// day a plane is upgraded would lift every pause it holds.
func checkVersion(top map[string]json.RawMessage, want string) error {
	version, err := member(top, "schema_version", str)
	switch {
	case err != nil:
		return malformed("%v", err)
	case version == want:
		return nil
	case version == upgradeVersion:
		return fmt.Errorf("%w: a signed body of %q, which names no plane; this build reads %q: sign it again with %s pause sign --plane-id <id>, which keeps its entries",
			ErrVersion, upgradeVersion, SignedVersion, brand.CLI)
	}
	return fmt.Errorf("%w: a signed body of %q, this build reads %q", ErrVersion, bounded(version), want)
}

// readHeader reads every member of a signed body but its version and its
// entries: the algorithm, the key id, the plane's id where plane is set, the
// tenant, the project, the file and the serial.
func readHeader(top map[string]json.RawMessage, plane bool) (Header, error) {
	var h Header
	var err error
	names := map[string]*string{"keyId": &h.KeyID, "tenant": &h.Tenant, "project": &h.Project, "file": &h.File}
	if plane {
		names["plane_id"] = &h.PlaneID
	}
	for name, to := range names {
		if *to, err = member(top, name, str); err != nil {
			return Header{}, malformed("%v", err)
		}
	}
	alg, err := member(top, "alg", str)
	if err != nil {
		return Header{}, malformed("%v", err)
	}
	if h.Serial, err = member(top, "serial", serial); err != nil {
		return Header{}, malformed("%v", err)
	}
	check := h.check
	if !plane {
		check = h.checkUnbound
	}
	if err := check(); err != nil {
		return Header{}, err
	}
	if alg != signedAlg {
		return Header{}, malformed("alg: not %s", signedAlg)
	}
	return h, nil
}

// check refuses a header checkUnbound refuses, and one whose plane id the
// contract's identifier rule refuses, an empty one among them.
func (h Header) check() error {
	if err := contract.CheckID(h.PlaneID); err != nil {
		return malformed("plane_id: %v", err)
	}
	return h.checkUnbound()
}

// checkUnbound refuses a header whose key id, tenant or project is empty,
// past its bound or outside the identifier rule, a file checkFile refuses,
// and a serial outside 1 to policy.MaxSerial.
func (h Header) checkUnbound() error {
	if err := checkName("keyId", h.KeyID, MaxIDBytes); err != nil {
		return malformed("%v", err)
	}
	if err := (Tenancy{Tenant: h.Tenant, Project: h.Project}).Check(); err != nil {
		return err
	}
	if err := checkFile(h.File); err != nil {
		return err
	}
	if h.Serial < 1 || h.Serial > policy.MaxSerial {
		return malformed("serial: %d is outside 1 to %d", h.Serial, int64(policy.MaxSerial))
	}
	return nil
}

// checkFile refuses a bound path that is empty, past MaxFilePathBytes, not
// absolute, not in its clean form, or holding a control character.
func checkFile(path string) error {
	switch {
	case path == "" || len(path) > MaxFilePathBytes:
		return malformed("file: empty or past %d bytes", MaxFilePathBytes)
	case !filepath.IsAbs(path) || filepath.Clean(path) != path:
		return malformed("file: not an absolute path in its clean form")
	case !utf8.ValidString(path) || strings.IndexFunc(path, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }) >= 0:
		return malformed("file: not UTF-8, or holding a control or format character")
	}
	return nil
}

// MarshalSigned is the canonical body of a signed document of h over d,
// refused where ParseSigned would not read it back as h and d.
func MarshalSigned(h Header, d Document) ([]byte, error) {
	if err := h.check(); err != nil {
		return nil, err
	}
	if err := d.Check(); err != nil {
		return nil, err
	}
	entries := make([]any, 0, len(d.Entries))
	for _, e := range d.Entries {
		scope := map[string]any{"kind": string(e.Scope.Kind)}
		for name, v := range map[string]string{"provider": e.Scope.Provider, "action": e.Scope.Action, "name": e.Scope.Name, "id": e.Scope.ID} {
			if v != "" {
				scope[name] = v
			}
		}
		entries = append(entries, map[string]any{
			"id": e.ID, "scope": scope, "created_at": e.CreatedAt.UTC().Format(time.RFC3339Nano), "reason": e.Reason,
		})
	}
	body, err := canon.Canonicalize(map[string]any{
		"schema_version": SignedVersion, "alg": signedAlg, "keyId": h.KeyID, "plane_id": h.PlaneID,
		"tenant": h.Tenant, "project": h.Project, "file": h.File, "serial": h.Serial, "entries": entries,
	})
	if err != nil {
		return nil, malformed("%v", err)
	}
	back, err := ParseSigned(body)
	if err != nil {
		return nil, err
	}
	if back.Header != h || !slices.EqualFunc(back.Entries, d.Entries, sameEntry) {
		return nil, malformed("the signed body does not read back as the document")
	}
	return body, nil
}

// signFile signs the body of h over d with s and returns the file's bytes.
func signFile(h Header, d Document, s Signer) ([]byte, error) {
	if s.Sign == nil || s.KeyID != h.KeyID {
		return nil, ErrSigner
	}
	body, err := MarshalSigned(h, d)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(PayloadType, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSigner, err)
	}
	raw, err := marshalEnvelope(policy.StatementEnvelope{
		PayloadType: PayloadType, Payload: body,
		Signatures: []policy.StatementSignature{{KeyID: h.KeyID, Signature: sig}},
	})
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxFileBytes {
		return nil, fmt.Errorf("%w: %d bytes, the bound is %d", ErrTooLarge, len(raw), MaxFileBytes)
	}
	return raw, nil
}

// serial reads a JSON integer from 1 to policy.MaxSerial spelled in plain
// decimal digits.
func serial(raw json.RawMessage) (int64, error) {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != string(raw) {
		return 0, fmt.Errorf("not an integer")
	}
	return n, nil
}

// digestOf is the digest the floor keeps of a signed body.
func digestOf(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}
