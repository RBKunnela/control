// Package checkpointlog keeps a plane's signed checkpoints, one envelope line
// each, in a log of segments beside the plane's spool or a collector's trail,
// and reads them back as the checkpoint export (ADR-0096).
package checkpointlog

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// ErrLine is a line that is not one checkpoint envelope this log keeps. Its
// text names what is at fault, never what the line holds.
var ErrLine = errors.New("checkpointlog: not a checkpoint envelope")

// ErrBinding is a checkpoint of another tenant, project or plane than the
// log's.
var ErrBinding = errors.New("checkpointlog: a checkpoint of another tenant, project or plane than the log's")

// ErrOwnFork is a checkpoint a plane's own log refuses: one of a sequence it
// holds with another envelope.
var ErrOwnFork = errors.New("checkpointlog: a plane's own log holds this sequence with another envelope")

// ErrOwnPruned is a checkpoint a plane's own log refuses: one of a sequence
// at or below the highest a prune removed of the plane, which it holds no
// longer.
var ErrOwnPruned = errors.New("checkpointlog: a plane's own log pruned this sequence, so the plane signed it before")

// Entry is what a log reads of one envelope line: whose checkpoint it is,
// its sequence, and the digest the next checkpoint names as its previous one.
// The signature is not checked.
type Entry struct {
	Plane, Tenant, Project string
	Sequence               uint64
	Digest                 string
}

// Parse reads line as one DSSE envelope of the checkpoint payload type, at
// most evidence.MaxLineBytes, whose payload checkpoint.Decode reads.
func Parse(line []byte) (Entry, error) {
	e, _, err := parse(line)
	return e, err
}

// envelopeID names what an envelope says, whatever its spelling: its payload
// type, payload, key id and signature.
type envelopeID [sha256.Size]byte

// parse is Parse, also returning the line's envelopeID.
func parse(line []byte) (Entry, envelopeID, error) {
	e, id, _, err := parseEnvelope(line)
	return e, id, err
}

// parseEnvelope is parse, also returning the envelope.
func parseEnvelope(line []byte) (Entry, envelopeID, checkpoint.Envelope, error) {
	env, err := checkpointfile.ParseEnvelope(line)
	if err != nil {
		return Entry{}, envelopeID{}, checkpoint.Envelope{}, fmt.Errorf("%w: %w", ErrLine, err)
	}
	if env.PayloadType != checkpoint.PayloadType {
		return Entry{}, envelopeID{}, checkpoint.Envelope{}, fmt.Errorf("%w: the payload type is not %s", ErrLine, checkpoint.PayloadType)
	}
	cp, err := checkpoint.Decode(env.Payload)
	if err != nil {
		return Entry{}, envelopeID{}, checkpoint.Envelope{}, fmt.Errorf("%w: %w", ErrLine, err)
	}
	return Entry{Plane: cp.GetPlaneId(), Tenant: cp.GetTenantId(), Project: cp.GetProjectId(), Sequence: cp.GetSequence(),
		Digest: checkpoint.Digest(env.Payload)}, idOf(env), env, nil
}

// idOf digests each member of env behind its length, so no two envelopes
// share one.
func idOf(env checkpoint.Envelope) envelopeID {
	h := sha256.New()
	for _, member := range [][]byte{[]byte(env.PayloadType), env.Payload, []byte(env.KeyID), env.Sig} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(member)))
		h.Write(n[:])
		h.Write(member)
	}
	return envelopeID(h.Sum(nil))
}

// Binding is whose checkpoints a log keeps: Tenant and Project always, and
// Plane, when set, for a plane's own log.
type Binding struct {
	Plane, Tenant, Project string
}

// refuses reports whether e is of another tenant, project or plane than b.
func (b Binding) refuses(e Entry) bool {
	return e.Tenant != b.Tenant || e.Project != b.Project || b.Plane != "" && e.Plane != b.Plane
}
