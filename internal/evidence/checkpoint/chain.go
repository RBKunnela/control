package checkpoint

import (
	"slices"

	evidencev1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1"
)

// accepted is a checkpoint whose signature its plane's key verifies, of the
// verified tenant and project: its seals count.
type accepted struct {
	cp      *evidencev1.Checkpoint
	payload []byte
	digest  string
	index   int
}

// chains judges every envelope and returns the accepted checkpoints, the
// chain faults and what each expected plane's checkpoints say. Both prune
// markers are unsigned, so the checkpoint export's head prune counts only
// beside the first evidence export's.
func chains(in Input) ([]accepted, []Fault, []Plane) {
	pruned := bothPruned(in)
	var faults []Fault
	byPlane := map[string][]accepted{}
	for i, env := range in.Checkpoints {
		a, fault := judgeEnvelope(in, env, i+1)
		if fault.Kind != 0 {
			faults = append(faults, fault)
			continue
		}
		byPlane[a.cp.GetPlaneId()] = append(byPlane[a.cp.GetPlaneId()], a)
	}
	ids := make([]string, 0, len(in.Planes))
	for id := range in.Planes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var all []accepted
	planes := make([]Plane, 0, len(ids))
	for _, id := range ids {
		list := byPlane[id]
		all = append(all, list...)
		faults = append(faults, sequenceFaults(id, list, pruned)...)
		planes = append(planes, summarise(id, list))
	}
	for i := range planes {
		for _, f := range faults {
			if f.Plane == planes[i].ID {
				planes[i].Faults++
			}
		}
	}
	return all, faults, planes
}

// bothPruned is whether both prune markers, the checkpoint export's and the
// first evidence export's, say the head was pruned.
func bothPruned(in Input) bool {
	return in.HeadPruned && len(in.Exports) > 0 && in.Exports[0].PrunedBefore > 0
}

// judgeEnvelope reads one envelope: its payload type and payload, its plane
// among those expected, its signature under that plane's key alone, and its
// tenant and project.
func judgeEnvelope(in Input, env Envelope, index int) (accepted, Fault) {
	if env.PayloadType != PayloadType {
		return accepted{}, Fault{Kind: Malformed, Index: index}
	}
	cp, err := Decode(env.Payload)
	if err != nil {
		return accepted{}, Fault{Kind: Malformed, Index: index}
	}
	at := Fault{Plane: cp.GetPlaneId(), Index: index, From: cp.GetSequence(), To: cp.GetSequence()}
	key, ok := in.Planes[cp.GetPlaneId()]
	if !ok {
		at.Kind = UnexpectedPlane
		return accepted{}, at
	}
	if !key.Verifies(env) {
		at.Kind = BadSignature
		return accepted{}, at
	}
	if cp.GetTenantId() != in.Tenant || cp.GetProjectId() != in.Project {
		at.Kind = OtherScope
		return accepted{}, at
	}
	return accepted{cp: cp, payload: env.Payload, digest: Digest(env.Payload), index: index}, Fault{}
}

// sequenceFaults judges one plane's accepted checkpoints in the export's
// order: a repeat, a fork, a step back, then the gaps between the sequences
// present, a first sequence other than 1 unless the head was pruned, and a
// previous digest that names no checkpoint of the sequence before.
func sequenceFaults(plane string, list []accepted, headPruned bool) []Fault {
	if len(list) == 0 {
		return []Fault{{Plane: plane, Kind: NoCheckpoint}}
	}
	var faults []Fault
	seen := map[uint64][]string{}
	var highest uint64
	for _, a := range list {
		s := a.cp.GetSequence()
		if kind := orderFault(seen[s], a.digest, s, highest); kind != 0 {
			faults = append(faults, Fault{Plane: plane, Kind: kind, Index: a.index, From: s, To: s})
		}
		if !slices.Contains(seen[s], a.digest) {
			seen[s] = append(seen[s], a.digest)
		}
		highest = max(highest, s)
	}
	faults = append(faults, gaps(plane, seen, headPruned)...)
	for _, a := range list {
		s := a.cp.GetSequence()
		prev, ok := seen[s-1]
		if s > 1 && ok && !slices.Contains(prev, a.cp.GetPrevCheckpointDigest()) {
			faults = append(faults, Fault{Plane: plane, Kind: PrevMismatch, Index: a.index, From: s, To: s})
		}
	}
	return faults
}

func orderFault(prior []string, digest string, s, highest uint64) FaultKind {
	switch {
	case slices.Contains(prior, digest):
		return Replay
	case len(prior) > 0:
		return Fork
	case s < highest:
		return OutOfOrder
	}
	return 0
}

// gaps reports every run of sequences missing between the first present and
// the last, and before the first unless the head was pruned.
func gaps(plane string, seen map[uint64][]string, headPruned bool) []Fault {
	sequences := make([]uint64, 0, len(seen))
	for s := range seen {
		sequences = append(sequences, s)
	}
	slices.Sort(sequences)
	var faults []Fault
	if !headPruned && sequences[0] != 1 {
		faults = append(faults, Fault{Plane: plane, Kind: NoStart, From: 1, To: sequences[0] - 1})
	}
	for i := 1; i < len(sequences); i++ {
		if sequences[i] != sequences[i-1]+1 {
			faults = append(faults, Fault{Plane: plane, Kind: Gap, From: sequences[i-1] + 1, To: sequences[i] - 1})
		}
	}
	return faults
}

// summarise is a plane's lowest and newest accepted sequence, and when the
// newest was issued.
func summarise(plane string, list []accepted) Plane {
	p := Plane{ID: plane, Checkpoints: len(list)}
	for _, a := range list {
		s := a.cp.GetSequence()
		if s > p.Newest {
			p.Newest, p.IssuedAt = s, a.cp.GetIssuedAt().AsTime()
		}
		if p.Lowest == 0 || s < p.Lowest {
			p.Lowest = s
		}
	}
	return p
}
