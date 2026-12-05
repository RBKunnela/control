// Package checkpoint reads a plane's signed checkpoints over the evidence
// trail and judges an exported trail against them (ADR-0096). It holds no
// clock and opens no file: a caller hands it the bytes.
package checkpoint

import (
	"cmp"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/pkg/contract"
)

// PayloadType is the DSSE payload type a checkpoint is signed under. It
// carries no product name, as the other signed files' types do not.
const PayloadType = "application/vnd.agent-checkpoint+json"

// MaxSealsPerCheckpoint bounds a checkpoint's seals, so that its envelope,
// with every identifier at its longest spelling, fits evidence.MaxLineBytes.
// A plane with more chains to seal issues several checkpoints in a row.
const MaxSealsPerCheckpoint = 255

// MaxPayloadBytes bounds a checkpoint's payload: the most whose envelope, in
// base64 beside the longest key id a reader takes, fits evidence.MaxLineBytes.
const MaxPayloadBytes = (evidence.MaxLineBytes - envelopeOverhead) / 4 * 3

// MaxKeyIDBytes bounds the key id an envelope names.
const MaxKeyIDBytes = 256

// envelopeOverhead is the envelope line without its payload's base64: the
// members, the payload type, the longest key id and an Ed25519 signature's
// 88 bytes of base64.
const envelopeOverhead = len(`{"payloadType":"","payload":"","signatures":[{"keyid":"","sig":""}]}`) +
	len(PayloadType) + MaxKeyIDBytes + 88

// ErrFormat is a checkpoint that is not one this package reads or writes. Its
// text names the member at fault and never what the member holds.
var ErrFormat = errors.New("checkpoint: not a checkpoint")

// Encode checks cp and returns its canonical bytes, the DSSE payload a plane
// signs: the protobuf JSON mapping in the evidence line's spelling.
func Encode(cp *evidencev1alpha1.Checkpoint) ([]byte, error) {
	if err := Check(cp); err != nil {
		return nil, err
	}
	payload, err := evidence.EncodeMessage(cp)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if err := fits(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// Decode reads payload as a checkpoint strictly: at most MaxPayloadBytes,
// one JSON object of the protobuf JSON mapping with no unknown member and no
// null, and a checkpoint Check accepts. It does not require the bytes to be
// the ones Encode writes.
func Decode(payload []byte) (*evidencev1alpha1.Checkpoint, error) {
	if err := fits(payload); err != nil {
		return nil, err
	}
	if evidence.HoldsNull(payload) {
		return nil, fmt.Errorf("%w: a null", ErrFormat)
	}
	cp := &evidencev1alpha1.Checkpoint{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(payload, cp); err != nil {
		return nil, fmt.Errorf("%w: not the JSON of a checkpoint", ErrFormat)
	}
	if err := Check(cp); err != nil {
		return nil, err
	}
	return cp, nil
}

// fits refuses a payload past MaxPayloadBytes. No checkpoint Check accepts
// encodes past it, so Encode's call guards the bound and Decode's enforces it.
func fits(payload []byte) error {
	if len(payload) > MaxPayloadBytes {
		return fmt.Errorf("%w: %d bytes, the bound is %d", ErrFormat, len(payload), MaxPayloadBytes)
	}
	return nil
}

// Digest is the previous checkpoint digest a checkpoint names for the one
// whose payload this is.
func Digest(payload []byte) string { return evidence.LineDigest(payload) }

// Check refuses a checkpoint whose plane, tenant or project the identifier
// rule refuses; whose sequence is 0; whose previous digest is not empty on
// sequence 1 and a link on every other; with no valid issued_at; or with
// more than MaxSealsPerCheckpoint seals, a seal Check refuses, or two seals
// out of order or of one chain.
func Check(cp *evidencev1alpha1.Checkpoint) error {
	if cp == nil {
		return fmt.Errorf("%w: nil", ErrFormat)
	}
	for _, id := range []struct{ name, value string }{
		{"plane_id", cp.GetPlaneId()}, {"tenant_id", cp.GetTenantId()}, {"project_id", cp.GetProjectId()},
	} {
		if contract.CheckID(id.value) != nil {
			return fmt.Errorf("%w: %s is not an identifier", ErrFormat, id.name)
		}
	}
	if err := checkSequence(cp.GetSequence(), cp.GetPrevCheckpointDigest()); err != nil {
		return err
	}
	if cp.GetIssuedAt() == nil || cp.GetIssuedAt().CheckValid() != nil {
		return fmt.Errorf("%w: issued_at is not a time", ErrFormat)
	}
	return checkSeals(cp.GetSeals())
}

func checkSequence(sequence uint64, prev string) error {
	switch {
	case sequence == 0:
		return fmt.Errorf("%w: sequence is 0", ErrFormat)
	case sequence == 1 && prev != "":
		return fmt.Errorf("%w: sequence 1 names a previous checkpoint", ErrFormat)
	case sequence > 1 && (prev == "" || evidence.CheckLink(prev) != nil):
		return fmt.Errorf("%w: prev_checkpoint_digest is not a digest", ErrFormat)
	}
	return nil
}

func checkSeals(seals []*evidencev1alpha1.Seal) error {
	if len(seals) > MaxSealsPerCheckpoint {
		return fmt.Errorf("%w: %d seals, the bound is %d", ErrFormat, len(seals), MaxSealsPerCheckpoint)
	}
	for i, s := range seals {
		if err := checkSeal(s); err != nil {
			return fmt.Errorf("%w: seal %d: %w", ErrFormat, i, err)
		}
		if i > 0 && compareSeals(seals[i-1], s) >= 0 {
			return fmt.Errorf("%w: seal %d is not after the one before it", ErrFormat, i)
		}
	}
	return nil
}

func checkSeal(s *evidencev1alpha1.Seal) error {
	switch {
	case contract.CheckID(s.GetRequestId()) != nil:
		return errors.New("request_id is not an identifier")
	case !isLink(s.GetChainStartDigest()):
		return errors.New("chain_start_digest is not a digest")
	case !isLink(s.GetLastLineDigest()):
		return errors.New("last_line_digest is not a digest")
	case s.GetEventCount() == 0:
		return errors.New("event_count is 0")
	case s.GetEventCount() == 1 && s.GetChainStartDigest() != s.GetLastLineDigest():
		return errors.New("a chain of one event whose last line is not its first")
	}
	return nil
}

// isLink is a present link: CheckLink passes an empty one.
func isLink(s string) bool { return s != "" && evidence.CheckLink(s) == nil }

func compareSeals(a, b *evidencev1alpha1.Seal) int {
	return cmp.Or(cmp.Compare(a.GetRequestId(), b.GetRequestId()), cmp.Compare(a.GetChainStartDigest(), b.GetChainStartDigest()))
}
