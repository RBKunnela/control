package detector

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	findingv1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/finding/v1alpha1"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policy/strictjson"
	"github.com/guardana/control/internal/policykey"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	// BatchKind is the kind a batch names.
	BatchKind = "detector-batch/v1alpha1"
	// BatchPayloadType is the DSSE payload type a detector signs a batch
	// under with the key its descriptor names.
	BatchPayloadType = "application/vnd.agent-detector-batch.v1alpha1+json"
	// MaxBatchFindings bounds the findings of one batch.
	MaxBatchFindings = 512
	// MaxBatchFileBytes bounds a batch's envelope.
	MaxBatchFileBytes = 8 << 20
)

var batchMembers = []string{"kind", "tenant_id", "project_id", "descriptor_digest", "sequence", "findings"}

// BatchState is what a batch's verification answered. It is a closed set;
// the zero BatchState is BatchUnknown, which accepts nothing.
type BatchState uint8

// The batch states.
const (
	// BatchUnknown is no answer: no admitted descriptor, no findings
	// checker, no last sequence or no time to judge by.
	BatchUnknown BatchState = iota
	BatchAccepted
	BatchMalformed
	BatchBadSignature
	BatchWrongScope
	// BatchWrongDescriptor is a batch naming a descriptor other than the
	// admitted one.
	BatchWrongDescriptor
	// BatchReplay is a sequence at or below the last one accepted.
	BatchReplay
	// BatchFindingRefused is a batch one of whose findings is refused, for
	// the cause the verdict names.
	BatchFindingRefused
	// BatchOutsideWindow is a batch judged before the admitted descriptor's
	// not_before or from its expires_at.
	BatchOutsideWindow
)

var batchStateNames = [...]string{"unknown", "accepted", "malformed", "bad_signature", "wrong_scope",
	"wrong_descriptor", "replay", "finding_refused", "outside_window"}

// String is the state's name, as a count names it.
func (s BatchState) String() string {
	if int(s) < len(batchStateNames) {
		return batchStateNames[s]
	}
	return batchStateNames[BatchUnknown]
}

// FindingCause is why a batch's finding is refused. It is a closed set.
type FindingCause uint8

// The causes.
const (
	FindingNone FindingCause = iota
	// FindingWrongScope is a finding of a tenant or project not the batch's.
	FindingWrongScope
	// FindingWrongDetector is a finding whose detector is not the admitted
	// descriptor's: its id, digest or rule pack, or a version missing.
	FindingWrongDetector
	// FindingAboveCap is a source stronger than the descriptor's highest.
	FindingAboveCap
	// FindingIDMismatch is a finding id other than ID computes.
	FindingIDMismatch
	// FindingRefused is a finding the findings checker refuses.
	FindingRefused
	// FindingDuplicateID is a finding whose id an earlier finding of the
	// batch carries.
	FindingDuplicateID
)

var findingCauseNames = [...]string{"", "wrong_scope", "wrong_detector", "above_cap", "id_mismatch", "refused", "duplicate_id"}

// String is the cause's name, as a count names it.
func (c FindingCause) String() string {
	if int(c) < len(findingCauseNames) {
		return findingCauseNames[c]
	}
	return findingCauseNames[FindingRefused]
}

// Checker holds one finding record to the findings log's rules; nil is a
// record the log takes.
type Checker func(*findingv1alpha1.FindingRecord) error

// BatchVerdict is VerifyBatch's answer. The zero BatchVerdict is
// BatchUnknown and carries no finding.
type BatchVerdict struct {
	state    BatchState
	sequence int64
	findings []*findingv1alpha1.FindingRecord
	index    int
	cause    FindingCause
}

// State is what the verification answered.
func (v BatchVerdict) State() BatchState { return v.state }

// Sequence is an accepted batch's sequence, and zero otherwise.
func (v BatchVerdict) Sequence() int64 {
	if v.state != BatchAccepted {
		return 0
	}
	return v.sequence
}

// Findings is a copy of an accepted batch's findings, in its order, and
// nil otherwise.
func (v BatchVerdict) Findings() []*findingv1alpha1.FindingRecord {
	if v.state != BatchAccepted {
		return nil
	}
	out := make([]*findingv1alpha1.FindingRecord, 0, len(v.findings))
	for _, f := range v.findings {
		out = append(out, proto.CloneOf(f))
	}
	return out
}

// Refused is the index of the finding a BatchFindingRefused verdict
// refused, and why.
func (v BatchVerdict) Refused() (int, FindingCause) { return v.index, v.cause }

func batchRefused(s BatchState) BatchVerdict { return BatchVerdict{state: s} }

// VerifyBatch judges a batch's envelope against an admitted descriptor and
// the last sequence accepted from it, zero before the first, at now, the
// first check that fails answering: the descriptor is admitted, a checker
// and a time are given and last is not negative (BatchUnknown); now is from
// the descriptor's not_before and before its expires_at
// (BatchOutsideWindow); the envelope is one DSSE envelope of at most
// MaxBatchFileBytes of the batch's payload type with one signature
// (BatchMalformed); the signature is the descriptor's key's
// (BatchBadSignature); the body holds exactly the batch's members, of its
// kind, with a sequence from 1 to the largest serial and 1 to
// MaxBatchFindings findings each a finding record (BatchMalformed); its
// tenant and project are the descriptor's (BatchWrongScope); it names the
// admitted descriptor's digest (BatchWrongDescriptor); its sequence is past
// last (BatchReplay); and each finding, in order, is of the batch's tenant
// and project, names the descriptor's detector, digest and rule pack and a
// version, claims a source within the descriptor's cap, carries the id ID
// computes from its members, is one the checker takes, and carries an id no
// earlier finding of the batch does (BatchFindingRefused). One refused
// finding refuses the whole batch.
func VerifyBatch(raw []byte, a Admission, last int64, now time.Time, check Checker) BatchVerdict {
	d, state := judgeable(a, last, now, check)
	if state != BatchAccepted {
		return batchRefused(state)
	}
	body, state := openBatch(raw, d)
	if state != BatchAccepted {
		return batchRefused(state)
	}
	b, ok := readBatch(body)
	switch {
	case !ok:
		return batchRefused(BatchMalformed)
	case b.tenant != d.tenant || b.project != d.project:
		return batchRefused(BatchWrongScope)
	case b.descriptor != d.digest:
		return batchRefused(BatchWrongDescriptor)
	case b.sequence <= last:
		return batchRefused(BatchReplay)
	}
	if i, cause := judgeFindings(b.findings, d, check); cause != FindingNone {
		return BatchVerdict{state: BatchFindingRefused, index: i, cause: cause}
	}
	return BatchVerdict{state: BatchAccepted, sequence: b.sequence, findings: b.findings}
}

// judgeable is the admitted descriptor and BatchAccepted when a batch can be
// judged at now, or the state that answers instead.
func judgeable(a Admission, last int64, now time.Time, check Checker) (Descriptor, BatchState) {
	d := a.Descriptor()
	switch {
	case a.State() != StateAdmitted || check == nil || last < 0 || now.IsZero():
		return Descriptor{}, BatchUnknown
	case now.Before(d.notBefore) || !now.Before(d.expiresAt):
		return Descriptor{}, BatchOutsideWindow
	}
	return d, BatchAccepted
}

// judgeFindings is the index of the first finding refused, and why, or
// FindingNone.
func judgeFindings(fs []*findingv1alpha1.FindingRecord, d Descriptor, check Checker) (int, FindingCause) {
	seen := make(map[string]bool, len(fs))
	for i, f := range fs {
		cause := judgeFinding(f, d, check)
		if id := f.GetFinding().GetFindingId(); cause == FindingNone && seen[id] {
			cause = FindingDuplicateID
		}
		if cause != FindingNone {
			return i, cause
		}
		seen[f.GetFinding().GetFindingId()] = true
	}
	return 0, FindingNone
}

// openBatch is the body of a batch envelope signed with d's key, and
// BatchAccepted, or the state that refuses it.
func openBatch(raw []byte, d Descriptor) ([]byte, BatchState) {
	env, err := policykey.ParseEnvelope(raw, MaxBatchFileBytes)
	if err != nil || env.PayloadType != BatchPayloadType || len(env.Signatures) != 1 {
		return nil, BatchMalformed
	}
	sig := env.Signatures[0]
	body := bytes.Clone(env.Payload)
	if bundle.VerifyBytesAs(BatchPayloadType, body, sig.Signature, sig.KeyID, bundle.Keyring{policykey.KeyID(d.key): d.PublicKey()}) != nil {
		return nil, BatchBadSignature
	}
	return body, BatchAccepted
}

type batch struct {
	tenant, project, descriptor string
	sequence                    int64
	findings                    []*findingv1alpha1.FindingRecord
}

func readBatch(body []byte) (batch, bool) {
	o, err := object(body, batchMembers, batchMembers)
	if err != nil {
		return batch{}, false
	}
	var b batch
	var ok [5]bool
	var kind string
	kind, ok[0] = strictjson.String(o["kind"])
	ok[0] = ok[0] && kind == BatchKind
	b.tenant, ok[1] = identifier(o["tenant_id"])
	b.project, ok[2] = identifier(o["project_id"])
	b.descriptor, ok[3] = strictjson.String(o["descriptor_digest"])
	b.sequence, ok[4] = serial(o["sequence"])
	if slices.Contains(ok[:], false) {
		return batch{}, false
	}
	b.findings, ok[0] = findings(o["findings"])
	return b, ok[0]
}

// findings reads raw as an array of 1 to MaxBatchFindings finding records,
// each refusing a member the record does not have.
func findings(raw json.RawMessage) ([]*findingv1alpha1.FindingRecord, bool) {
	var items []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &items) != nil || len(items) == 0 || len(items) > MaxBatchFindings {
		return nil, false
	}
	out := make([]*findingv1alpha1.FindingRecord, 0, len(items))
	for _, item := range items {
		f := &findingv1alpha1.FindingRecord{}
		if len(item) == 0 || item[0] != '{' || protojson.Unmarshal(item, f) != nil {
			return nil, false
		}
		out = append(out, f)
	}
	return out, true
}

func judgeFinding(r *findingv1alpha1.FindingRecord, d Descriptor, check Checker) FindingCause {
	f, det := r.GetFinding(), r.GetDetector()
	pack := det.GetRulePack()
	switch {
	case r.GetTenantId() != d.tenant || r.GetProjectId() != d.project:
		return FindingWrongScope
	case det.GetDetectorId() != d.detectorID || det.GetDescriptorDigest() != d.digest || det.GetVersion() == "" ||
		(RulePack{ID: pack.GetPackId(), Version: pack.GetVersion(), Digest: pack.GetDigest()}) != d.pack:
		return FindingWrongDetector
	case !WithinCap(f.GetSource(), d.highest):
		return FindingAboveCap
	case f.GetFindingId() != ID(d.detectorID, d.tenant, d.project, f.GetRunId(), f.GetRuleId(), f.GetRuleVersion(), r.GetAnchor()):
		return FindingIDMismatch
	case check(r) != nil:
		return FindingRefused
	}
	return FindingNone
}
