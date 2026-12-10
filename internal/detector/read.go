package detector

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/canon"
	"github.com/guardana/control/internal/policy"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policy/strictjson"
	"github.com/guardana/control/internal/policykey"
)

// errMalformed is every refusal of a document's shape. It never quotes the
// document.
var errMalformed = errors.New("detector: malformed")

// object reads raw as one object of exactly the members names lists, every
// one of required among them.
func object(raw []byte, names, required []string) (strictjson.Object, error) {
	o, err := strictjson.ReadObject(raw)
	if err != nil || o.Only(names...) != nil || o.Require(required...) != nil {
		return nil, errMalformed
	}
	return o, nil
}

// identifier reads raw as an identifier the v1 contract takes.
func identifier(raw json.RawMessage) (string, bool) {
	s, ok := strictjson.String(raw)
	return s, ok && policy.ValidID(s)
}

// outsideID reads raw as the id of a detector outside the product.
func outsideID(raw json.RawMessage) (string, bool) {
	s, ok := strictjson.String(raw)
	return s, ok && OutsideID(s)
}

// serial reads raw as an integer literal from 1 to policy.MaxSerial.
func serial(raw json.RawMessage) (int64, bool) {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return n, err == nil && n >= 1 && n <= policy.MaxSerial
}

// instant reads raw as an RFC 3339 time in UTC to the second, in its one
// spelling. The form is checked before the time is parsed, so no offset
// reaches time.Parse, which looks an offset up in the local zone.
func instant(raw json.RawMessage) (time.Time, bool) {
	s, ok := strictjson.String(raw)
	if !ok || !utcSecondForm(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil && t.UTC().Format(time.RFC3339) == s
}

// utcSecondForm reports whether s is spelled as "2006-01-02T15:04:05Z".
func utcSecondForm(s string) bool {
	const form = "dddd-dd-ddTdd:dd:ddZ"
	if len(s) != len(form) {
		return false
	}
	for i := range len(form) {
		if form[i] == 'd' && (s[i] < '0' || s[i] > '9') || form[i] != 'd' && s[i] != form[i] {
			return false
		}
	}
	return true
}

// publicKey reads raw as the base64 of an Ed25519 public key in its one
// spelling, refusing a key of small order.
func publicKey(raw json.RawMessage) (ed25519.PublicKey, bool) {
	s, ok := strictjson.String(raw)
	if !ok {
		return nil, false
	}
	key, err := policykey.ParsePublic(s)
	if err != nil || policykey.FormatPublic(key) != s || bundle.WeakKey(key) {
		return nil, false
	}
	return key, true
}

// sources are the source classes a descriptor may cap at, by their names on
// the wire; the unspecified source is none of them.
var sources = map[string]controlv1.FindingSource{
	"FINDING_SOURCE_DETERMINISTIC": controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC,
	"FINDING_SOURCE_HEURISTIC":     controlv1.FindingSource_FINDING_SOURCE_HEURISTIC,
	"FINDING_SOURCE_MODEL":         controlv1.FindingSource_FINDING_SOURCE_MODEL,
}

func source(raw json.RawMessage) (controlv1.FindingSource, bool) {
	s, ok := strictjson.String(raw)
	v, known := sources[s]
	return v, ok && known
}

// RulePack names the rule pack a detector applies.
type RulePack struct {
	ID, Version string
	// Digest is "sha256:" and 64 lowercase hex digits of SHA-256 over the
	// pack's canonical JSON.
	Digest string
}

var rulePackMembers = []string{"pack_id", "version", "digest"}

func rulePack(raw json.RawMessage) (RulePack, bool) {
	o, err := object(raw, rulePackMembers, rulePackMembers)
	if err != nil {
		return RulePack{}, false
	}
	var p RulePack
	var idOK, versionOK, digestOK bool
	p.ID, idOK = identifier(o["pack_id"])
	p.Version, versionOK = identifier(o["version"])
	p.Digest, digestOK = strictjson.String(o["digest"])
	return p, idOK && versionOK && digestOK && canon.ValidDigest(p.Digest)
}

// canonical refuses a body that is not its own canonical JSON, so one
// document has one digest.
func canonical(body []byte) bool {
	c, err := canon.CanonicalizeJSON(body)
	return err == nil && string(c) == string(body)
}
