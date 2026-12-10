package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/approvals"
	"github.com/guardana/control/internal/policy/strictjson"
	"github.com/guardana/control/pkg/contract"
)

// NoticeKind is the kind every notice names; a reader refuses any other.
const NoticeKind = "notifier/v1alpha1"

// The sources a notice comes from.
const (
	SourceFinding = "finding"
	SourceHeld    = "held"
)

// ReceiverWindow is how far a signature's timestamp may stand from the
// receiver's clock, either way, before the receiver refuses it.
const ReceiverWindow = 300 * time.Second

// expiresLayout is the one spelling of expires_at: UTC, to the second.
const expiresLayout = "2006-01-02T15:04:05Z"

// Notice is one notifier/v1alpha1 notice. It carries identifiers only: no
// arguments, no prompt and no tool content. The finding members are set for
// a finding and the held members for a held call, never both.
type Notice struct {
	Kind, NoticeID, Source, TenantID, ProjectID string

	FindingID, Verdict, RuleID, RuleVersion, RunID, ProcedureID, ProcedureVersion string

	ApprovalID, ActionDigest, ToolName, Principal, ExpiresAt string
}

// findingWire and heldWire are the two shapes of a notice, members in the
// order the canonical line spells them.
type findingWire struct {
	Kind             string `json:"kind"`
	NoticeID         string `json:"notice_id"`
	Source           string `json:"source"`
	TenantID         string `json:"tenant_id"`
	ProjectID        string `json:"project_id"`
	FindingID        string `json:"finding_id"`
	Verdict          string `json:"verdict"`
	RuleID           string `json:"rule_id"`
	RuleVersion      string `json:"rule_version"`
	RunID            string `json:"run_id"`
	ProcedureID      string `json:"procedure_id"`
	ProcedureVersion string `json:"procedure_version"`
}

type heldWire struct {
	Kind         string `json:"kind"`
	NoticeID     string `json:"notice_id"`
	Source       string `json:"source"`
	TenantID     string `json:"tenant_id"`
	ProjectID    string `json:"project_id"`
	ApprovalID   string `json:"approval_id"`
	ActionDigest string `json:"action_digest"`
	ToolName     string `json:"tool_name"`
	Principal    string `json:"principal"`
	ExpiresAt    string `json:"expires_at"`
}

var (
	commonMembers  = []string{"kind", "notice_id", "source", "tenant_id", "project_id"}
	findingMembers = append(slices.Clone(commonMembers),
		"finding_id", "verdict", "rule_id", "rule_version", "run_id", "procedure_id", "procedure_version")
	heldMembers = append(slices.Clone(commonMembers),
		"approval_id", "action_digest", "tool_name", "principal", "expires_at")
)

// NoticeRefusal is a notice ReadNotice refuses, naming the member it refuses
// over, or "line" for input that is not one canonical object. errors.Is
// matches it as ErrNotice.
type NoticeRefusal struct {
	Member, Why string
}

func (r *NoticeRefusal) Error() string {
	msg := string(ErrNotice) + ": " + strconv.Quote(r.Member)
	if r.Why != "" {
		msg += ": " + r.Why
	}
	return msg
}

// Unwrap makes the refusal ErrNotice to errors.Is.
func (r *NoticeRefusal) Unwrap() error { return ErrNotice }

func refused(member, why string) error { return &NoticeRefusal{Member: member, Why: why} }

// NoticeID is the notice id of one delivery key from source in one tenant
// and project: "ntc-" and the first 32 lowercase hex digits of SHA-256 over
// notice-id:1, the tenant, the project, the source and the key, each preceded
// by its length as eight big-endian bytes. A receiver drops a notice id it
// has seen.
func NoticeID(tenant, project, source, key string) string {
	h := sha256.New()
	for _, part := range []string{"notice-id:1", tenant, project, source, key} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return "ntc-" + hex.EncodeToString(h.Sum(nil))[:32]
}

// HeldKey is the delivery key of a held call: its approval id and ":held",
// which no finding key ends in.
func HeldKey(approvalID string) string { return approvalID + ":" + SourceHeld }

// Key is the delivery key a notice's members name.
func (n Notice) Key() string {
	if n.Source == SourceHeld {
		return HeldKey(n.ApprovalID)
	}
	return n.FindingID + ":" + n.Verdict
}

// MarshalNotice fills in the kind and the notice id and returns the canonical
// line, newline included, after holding it to ReadNotice: a notice this
// package would refuse to read is never written.
func MarshalNotice(n Notice) ([]byte, error) {
	n.Kind, n.NoticeID = NoticeKind, n.ownID()
	line, err := canonical(n)
	if err != nil {
		return nil, err
	}
	if _, err := ReadNotice(line); err != nil {
		return nil, err
	}
	return line, nil
}

// ownID is the notice id of n's own tenant, project, source and key.
func (n Notice) ownID() string { return NoticeID(n.TenantID, n.ProjectID, n.Source, n.Key()) }

// canonical is the notice's one spelling: its source's members in order, no
// white space, then a newline. No value holds a control character or a line
// or paragraph separator, so the only characters escaped are a quote and a
// backslash, as \" and \\; every other character is written as itself.
func canonical(n Notice) ([]byte, error) {
	var v any
	switch n.Source {
	case SourceFinding:
		v = findingWire{n.Kind, n.NoticeID, n.Source, n.TenantID, n.ProjectID,
			n.FindingID, n.Verdict, n.RuleID, n.RuleVersion, n.RunID, n.ProcedureID, n.ProcedureVersion}
	case SourceHeld:
		v = heldWire{n.Kind, n.NoticeID, n.Source, n.TenantID, n.ProjectID,
			n.ApprovalID, n.ActionDigest, n.ToolName, n.Principal, n.ExpiresAt}
	default:
		return nil, refused("source", "")
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, refused("line", err.Error())
	}
	return b.Bytes(), nil
}

// ReadNotice reads one notice line, its newline optional, and refuses with a
// NoticeRefusal naming the member, which errors.Is matches as ErrNotice,
// anything it does not read exactly: another
// kind or source, a member the source does not have or lacks, a value out of
// its shape, a notice id that is not its key's, or a spelling that is not the
// canonical one.
func ReadNotice(line []byte) (Notice, error) {
	body := bytes.TrimSuffix(line, []byte("\n"))
	// The object reader decodes both to U+FFFD, which would refuse the line
	// over a member name the bytes do not spell.
	if !utf8.Valid(body) || unpairedSurrogate(body) {
		return Notice{}, refused("line", "not UTF-8 text")
	}
	o, err := strictjson.ReadObject(body)
	if err != nil {
		return Notice{}, refused("line", err.Error())
	}
	var n Notice
	if n.Kind, err = member(o, "kind"); err != nil {
		return Notice{}, err
	}
	if n.Kind != NoticeKind {
		return Notice{}, refused("kind", "")
	}
	if n.Source, err = member(o, "source"); err != nil {
		return Notice{}, err
	}
	if err := n.readMembers(o); err != nil {
		return Notice{}, err
	}
	if err := n.checkValues(); err != nil {
		return Notice{}, err
	}
	want, err := canonical(n)
	if err != nil {
		return Notice{}, err
	}
	if !bytes.Equal(append(slices.Clone(body), '\n'), want) {
		return Notice{}, refused("line", "not the notice's canonical spelling")
	}
	return n, nil
}

// readMembers reads every member of n's source into n, refusing a member
// the source does not have and one it lacks.
func (n *Notice) readMembers(o strictjson.Object) error {
	members := map[string]*string{"notice_id": &n.NoticeID, "tenant_id": &n.TenantID, "project_id": &n.ProjectID}
	var names []string
	switch n.Source {
	case SourceFinding:
		names = findingMembers
		maps.Copy(members, map[string]*string{"finding_id": &n.FindingID, "verdict": &n.Verdict, "rule_id": &n.RuleID,
			"rule_version": &n.RuleVersion, "run_id": &n.RunID, "procedure_id": &n.ProcedureID, "procedure_version": &n.ProcedureVersion})
	case SourceHeld:
		names = heldMembers
		maps.Copy(members, map[string]*string{"approval_id": &n.ApprovalID, "action_digest": &n.ActionDigest,
			"tool_name": &n.ToolName, "principal": &n.Principal, "expires_at": &n.ExpiresAt})
	default:
		return refused("source", "")
	}
	if err := onlyMembers(o, names, n.Source); err != nil {
		return err
	}
	for _, name := range names {
		if p, ok := members[name]; ok {
			v, err := member(o, name)
			if err != nil {
				return err
			}
			*p = v
		}
	}
	return nil
}

// member reads one required member as a value of the notice's shape.
func member(o strictjson.Object, name string) (string, error) {
	raw, ok := o[name]
	if !ok {
		return "", refused(name, "missing")
	}
	s, ok := strictjson.String(raw)
	if !ok {
		return "", refused(name, "not a string")
	}
	if err := value(s); err != nil {
		return "", refused(name, err.Error())
	}
	return s, nil
}

// onlyMembers refuses, naming the first in order, a member names lacks.
func onlyMembers(o strictjson.Object, names []string, source string) error {
	var unknown []string
	for name := range o {
		if !slices.Contains(names, name) {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	slices.Sort(unknown)
	return refused(unknown[0], "not a member of a "+source+" notice")
}

// value refuses a member value the contract's identifier rule refuses: one
// that is empty, past contract.MaxStringBytes, not UTF-8, or holds a control
// or format character, so every identifier a finding or a hold carries fits.
func value(s string) error { return contract.CheckID(s) }

func (n Notice) checkValues() error {
	if !strings.HasPrefix(n.NoticeID, "ntc-") || !lowerHex(n.NoticeID[4:], 32) {
		return refused("notice_id", "")
	}
	check := n.checkHeld
	if n.Source == SourceFinding {
		check = n.checkFinding
	}
	if err := check(); err != nil {
		return err
	}
	if n.NoticeID != n.ownID() {
		return refused("notice_id", "")
	}
	return nil
}

func (n Notice) checkFinding() error {
	hexID, ok := strings.CutPrefix(n.FindingID, "fnd-")
	if !ok || !lowerHex(hexID, 32) {
		return refused("finding_id", "")
	}
	if v, known := controlv1.FindingVerdict_value[n.Verdict]; !known || v == 0 {
		return refused("verdict", "")
	}
	return nil
}

func (n Notice) checkHeld() error {
	if approvals.CheckApprovalID(n.ApprovalID) != nil {
		return refused("approval_id", "")
	}
	hexDigest, ok := strings.CutPrefix(n.ActionDigest, "sha256:")
	if !ok || !lowerHex(hexDigest, 64) {
		return refused("action_digest", "")
	}
	if t, err := time.Parse(expiresLayout, n.ExpiresAt); err != nil || t.Format(expiresLayout) != n.ExpiresAt {
		return refused("expires_at", "")
	}
	return nil
}

// SignedString is what the signature covers: "v1.", the timestamp in
// decimal seconds, ".", and the body exactly as sent.
func SignedString(timestamp int64, body []byte) []byte {
	return append([]byte("v1."+strconv.FormatInt(timestamp, 10)+"."), body...)
}

// Signature is the X-Notice-Signature value: "v1=" and the lowercase hex
// HMAC-SHA256 under key of SignedString.
func Signature(key []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(SignedString(timestamp, body))
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature is the receiver's check: the timestamp header is decimal
// seconds within ReceiverWindow of now, either way, and the signature header
// is the one key gives the timestamp and body. It refuses with ErrTimestamp,
// ErrWindow or ErrSignature.
func VerifySignature(key []byte, timestamp, signature string, body []byte, now time.Time) error {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || strconv.FormatInt(ts, 10) != timestamp {
		return ErrTimestamp
	}
	if d := now.Sub(time.Unix(ts, 0)); d > ReceiverWindow || d < -ReceiverWindow {
		return ErrWindow
	}
	if !hmac.Equal([]byte(signature), []byte(Signature(key, ts, body))) {
		return ErrSignature
	}
	return nil
}

// unpairedSurrogate reports whether b escapes a UTF-16 surrogate other than
// a high one followed at once by an escaped low one.
func unpairedSurrogate(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		unit, ok := escapedUnit(b[i:])
		if !ok {
			i++ // a two-character escape, \\ among them
			continue
		}
		i += 5
		switch {
		case unit < 0xd800 || unit > 0xdfff:
		case unit > 0xdbff:
			return true
		default:
			low, ok := escapedUnit(b[i+1:])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 6
		}
	}
	return false
}

// escapedUnit is the code unit of a \uXXXX escape at the start of b.
func escapedUnit(b []byte) (rune, bool) {
	var unit [2]byte
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	if _, err := hex.Decode(unit[:], b[2:6]); err != nil {
		return 0, false
	}
	return rune(unit[0])<<8 | rune(unit[1]), true
}
