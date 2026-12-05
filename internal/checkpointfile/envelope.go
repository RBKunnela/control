// Package checkpointfile writes and reads the files a trail verification
// takes: a checkpoint's signed envelope, the checkpoint export, and the
// evidence export as the verifier reads it (ADR-0096). The judgement is
// internal/evidence/checkpoint's; this package decodes base64 and JSON for it.
package checkpointfile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence"
	"github.com/guardana/control/internal/evidence/checkpoint"
	"github.com/guardana/control/internal/policy/bundle"
	"github.com/guardana/control/internal/policykey"
)

// ErrEnvelope is a line that is not one checkpoint envelope. Its text names
// the member at fault, never what the line holds.
var ErrEnvelope = errors.New("checkpointfile: not a checkpoint envelope")

// The members of an envelope and of its one signature, as every DSSE file of
// this module spells them.
var (
	envelopeMembers  = []string{"payloadType", "payload", "signatures"}
	signatureMembers = []string{"keyid", "sig"}
)

type envelopeJSON struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []signatureJSON `json:"signatures"`
}

type signatureJSON struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Sign encodes cp, signs it with key under checkpoint.PayloadType and the
// key's id, and returns the envelope line, without a line end, and the
// digest the next checkpoint names as its previous one.
func Sign(cp *evidencev1alpha1.Checkpoint, key ed25519.PrivateKey) (line []byte, digest string, err error) {
	payload, err := checkpoint.Encode(cp)
	if err != nil {
		return nil, "", err
	}
	sig, err := bundle.SignBytesAs(checkpoint.PayloadType, payload, key)
	if err != nil {
		return nil, "", err
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	line, err = marshalEnvelope(checkpoint.Envelope{PayloadType: checkpoint.PayloadType, Payload: payload,
		KeyID: policykey.KeyID(pub), Sig: sig})
	if err != nil {
		return nil, "", err
	}
	return line, checkpoint.Digest(payload), nil
}

// marshalEnvelope is env's line, refused past evidence.MaxLineBytes.
func marshalEnvelope(env checkpoint.Envelope) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(envelopeJSON{PayloadType: env.PayloadType, Payload: base64.StdEncoding.EncodeToString(env.Payload),
		Signatures: []signatureJSON{{KeyID: env.KeyID, Sig: base64.StdEncoding.EncodeToString(env.Sig)}}})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	line := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(line) > evidence.MaxLineBytes {
		return nil, fmt.Errorf("%w: %d bytes, the bound is %d", ErrEnvelope, len(line), evidence.MaxLineBytes)
	}
	return line, nil
}

// ParseEnvelope reads line as one strict DSSE envelope of one signature: at
// most evidence.MaxLineBytes, each member named once and none other, a key
// id of at most checkpoint.MaxKeyIDBytes, payload and signature in standard
// base64 spelled the one way it encodes back to. It checks no signature and
// reads no payload.
func ParseEnvelope(line []byte) (checkpoint.Envelope, error) {
	if len(line) > evidence.MaxLineBytes {
		return checkpoint.Envelope{}, fmt.Errorf("%w: %d bytes, the bound is %d", ErrEnvelope, len(line), evidence.MaxLineBytes)
	}
	top, err := object(line, envelopeMembers, envelopeMembers)
	if err != nil {
		return checkpoint.Envelope{}, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	var env checkpoint.Envelope
	if env.PayloadType, err = top.str("payloadType"); err != nil {
		return checkpoint.Envelope{}, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	if env.Payload, err = top.base64("payload"); err != nil {
		return checkpoint.Envelope{}, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	var sigs []json.RawMessage
	if json.Unmarshal(top["signatures"], &sigs) != nil || len(sigs) != 1 {
		return checkpoint.Envelope{}, fmt.Errorf("%w: signatures: not a list of one", ErrEnvelope)
	}
	sig, err := object(sigs[0], signatureMembers, signatureMembers)
	if err != nil {
		return checkpoint.Envelope{}, fmt.Errorf("%w: signatures: %w", ErrEnvelope, err)
	}
	if env.KeyID, err = sig.str("keyid"); err != nil || env.KeyID == "" || len(env.KeyID) > checkpoint.MaxKeyIDBytes {
		return checkpoint.Envelope{}, fmt.Errorf("%w: keyid: empty, past %d bytes or not a string", ErrEnvelope, checkpoint.MaxKeyIDBytes)
	}
	if env.Sig, err = sig.base64("sig"); err != nil {
		return checkpoint.Envelope{}, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	return env, nil
}
