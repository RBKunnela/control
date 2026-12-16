package checkpoint

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/guardana/control/internal/policy/bundle"
)

// Anchor is what a checkpoint anchor holds: for each plane, every envelope
// a checkpoint log held at the plane's newest sequence when the anchor was
// taken. Only its envelopes' signed payloads are compared; its other members
// are unsigned and must say what those payloads say.
type Anchor struct {
	Planes []Anchored
}

// Anchored is one plane of an anchor: the plane, tenant, project and
// sequence the anchor states, the envelopes at that sequence, and the prune
// mark the log held for the plane, for information only.
type Anchored struct {
	Plane, Tenant, Project string
	Sequence               uint64
	Envelopes              []Envelope
	PrunedThrough          uint64
	HasPruneMark           bool
}

// AnchorVerdict is what an anchor says of one expected plane. The zero
// value is unknown and is never a match.
type AnchorVerdict uint8

// The anchor verdicts.
const (
	AnchorUnknown AnchorVerdict = iota
	// Matched: the export holds the anchored checkpoint and the chain from
	// the export's newest checkpoint reaches it.
	Matched
	// Contradicted: the anchor holds a fork, or the export lacks the
	// anchored checkpoint, ending below it, missing it in a gap or holding
	// another at its sequence, or its newest checkpoint does not chain down
	// to it.
	Contradicted
	// NotCheckable: the anchor holds nothing of the plane, the export holds
	// no checkpoint of it, or the anchored sequence lies in the export's
	// pruned head, which only unsigned markers vouch for.
	NotCheckable
)

var anchorVerdictNames = [...]string{"unknown", "matched", "contradicted", "not_checkable"}

func (v AnchorVerdict) String() string {
	if int(v) < len(anchorVerdictNames) {
		return anchorVerdictNames[v]
	}
	return anchorVerdictNames[AnchorUnknown]
}

// AnchorResult is an anchor's verdict on one expected plane, the sequence
// it anchors and how many envelopes it holds there; both are 0 when it
// holds nothing of the plane. GoneFrom through GoneTo, 0 when none, are
// the checkpoints the anchor's log held that lie below the export's lowest:
// pruned or removed, which the anchor cannot tell. They change no verdict.
type AnchorResult struct {
	Plane            string
	Verdict          AnchorVerdict
	Sequence         uint64
	Envelopes        int
	GoneFrom, GoneTo uint64
}

// anchoredPayload is one anchored envelope's payload and its digest.
type anchoredPayload struct {
	payload []byte
	digest  string
}

// checkAnchor refuses an anchor naming a plane with no expected key, an
// envelope that is not a checkpoint its plane's key signed, a payload of
// another plane, tenant, project or sequence than the anchor states or of
// another scope than the verified one, and one payload given twice. It
// returns each plane's anchored payloads.
func checkAnchor(in Input) (map[string][]anchoredPayload, error) {
	out := map[string][]anchoredPayload{}
	if in.Anchor == nil {
		return out, nil
	}
	for _, a := range in.Anchor.Planes {
		key, ok := in.Planes[a.Plane]
		if !ok {
			return nil, fmt.Errorf("%w: the anchor holds plane %s, and no --plane key is given for it", ErrInput, strconv.QuoteToASCII(a.Plane))
		}
		if _, twice := out[a.Plane]; twice || len(a.Envelopes) == 0 {
			return nil, fmt.Errorf("%w: the anchor holds plane %s twice or with no envelope", ErrInput, strconv.QuoteToASCII(a.Plane))
		}
		list := make([]anchoredPayload, 0, len(a.Envelopes))
		for i, env := range a.Envelopes {
			if err := checkAnchored(in, a, key, env); err != nil {
				return nil, fmt.Errorf("%w: the anchor's plane %s, envelope %d: %w", ErrInput, strconv.QuoteToASCII(a.Plane), i+1, err)
			}
			if slices.ContainsFunc(list, func(p anchoredPayload) bool { return bytes.Equal(p.payload, env.Payload) }) {
				return nil, fmt.Errorf("%w: the anchor's plane %s holds one payload twice", ErrInput, strconv.QuoteToASCII(a.Plane))
			}
			list = append(list, anchoredPayload{payload: env.Payload, digest: Digest(env.Payload)})
		}
		out[a.Plane] = list
	}
	return out, nil
}

// checkAnchored is the refusal of one anchored envelope, or nil.
func checkAnchored(in Input, a Anchored, key Key, env Envelope) error {
	if env.PayloadType != PayloadType {
		return fmt.Errorf("not of payload type %s", PayloadType)
	}
	cp, err := Decode(env.Payload)
	if err != nil {
		return fmt.Errorf("the payload: %w", err)
	}
	if !key.Verifies(env) {
		return errors.New("the signature does not verify under the --plane key")
	}
	switch {
	case cp.GetPlaneId() != a.Plane || cp.GetTenantId() != a.Tenant || cp.GetProjectId() != a.Project || cp.GetSequence() != a.Sequence:
		return errors.New("the signed payload names another plane, tenant, project or sequence than the anchor states")
	case cp.GetTenantId() != in.Tenant || cp.GetProjectId() != in.Project:
		return errors.New("a checkpoint of another tenant or project than the verified one")
	}
	return nil
}

// Verifies reports whether key alone verifies env's signature.
func (key Key) Verifies(env Envelope) bool {
	return bundle.VerifyBytesAs(PayloadType, env.Payload, env.Sig, env.KeyID, bundle.Keyring{key.ID: key.Public}) == nil
}

// judgeAnchor gives every expected plane, in id order, the anchor's
// verdict over its accepted checkpoints. headPruned is whether both prune
// markers say the head of the export was pruned.
func judgeAnchor(in Input, anchored map[string][]anchoredPayload, acc []accepted, headPruned bool) []AnchorResult {
	byPlane := map[string][]accepted{}
	for _, a := range acc {
		byPlane[a.cp.GetPlaneId()] = append(byPlane[a.cp.GetPlaneId()], a)
	}
	planes := map[string]Anchored{}
	for _, a := range in.Anchor.Planes {
		planes[a.Plane] = a
	}
	ids := make([]string, 0, len(in.Planes))
	for id := range in.Planes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]AnchorResult, 0, len(ids))
	for _, id := range ids {
		r := AnchorResult{Plane: id, Sequence: planes[id].Sequence, Envelopes: len(anchored[id])}
		r.Verdict = anchorVerdict(anchored[id], r.Sequence, byPlane[id], headPruned)
		if len(anchored[id]) > 0 && len(byPlane[id]) > 0 {
			r.GoneFrom, r.GoneTo = gone(planes[id], summarise("", byPlane[id]).Lowest)
		}
		out = append(out, r)
	}
	return out
}

// gone is the range of checkpoints the anchor's log held of a plane, past
// its prune mark through the anchored sequence, that lie below lowest, or
// 0 and 0 when there is none. The mark is unsigned, so the range only
// informs.
func gone(a Anchored, lowest uint64) (from, to uint64) {
	from = 1
	if a.HasPruneMark {
		if a.PrunedThrough >= a.Sequence {
			return 0, 0
		}
		from = a.PrunedThrough + 1
	}
	if lowest <= from {
		return 0, 0
	}
	return from, min(lowest-1, a.Sequence)
}

// anchorVerdict is the verdict on one plane anchored at sequence by
// payloads, over its accepted checkpoints list.
func anchorVerdict(payloads []anchoredPayload, sequence uint64, list []accepted, headPruned bool) AnchorVerdict {
	switch {
	case len(payloads) == 0:
		return NotCheckable
	case len(payloads) > 1:
		return Contradicted
	case len(list) == 0:
		return NotCheckable
	}
	p := summarise("", list)
	if headPruned && sequence < p.Lowest {
		return NotCheckable
	}
	held := slices.ContainsFunc(list, func(a accepted) bool { return bytes.Equal(a.payload, payloads[0].payload) })
	if !held || !reaches(list, p.Newest, sequence, payloads[0].digest) {
		return Contradicted
	}
	return Matched
}

// reaches reports whether the previous digests, followed down from every
// checkpoint at newest, name digest at sequence. A sequence between the two
// that list does not hold breaks the walk, so it takes at most one step per
// sequence present.
func reaches(list []accepted, newest, sequence uint64, digest string) bool {
	at := map[uint64][]accepted{}
	for _, a := range list {
		at[a.cp.GetSequence()] = append(at[a.cp.GetSequence()], a)
	}
	names := map[string]bool{}
	for _, a := range at[newest] {
		names[a.digest] = true
	}
	for s := newest; s > sequence; s-- {
		below := map[string]bool{}
		for _, a := range at[s] {
			if names[a.digest] {
				below[a.cp.GetPrevCheckpointDigest()] = true
			}
		}
		if len(below) == 0 {
			return false
		}
		names = below
	}
	return names[digest]
}
