package checkpoint

import (
	"crypto/ed25519"
	"fmt"
	"slices"

	evidencev1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1"
	"github.com/guardana/control/pkg/contract"
)

// Verify judges the exported trail against the checkpoints: one verdict per
// request, named by an event or by a seal of an accepted checkpoint, the
// faults of each expected plane's chain, and, given an anchor, its verdict on
// each expected plane. It refuses, with ErrInput or
// ErrBound, input it cannot judge whole, and then reports nothing.
//
// A checkpoint is accepted when its payload type is PayloadType, its payload
// decodes, its plane is expected, the key pinned to that plane verifies its
// signature, and it names the verified tenant and project. Only an accepted
// checkpoint's seals count.
func Verify(in Input) (Report, error) {
	rep, _, err := verify(in)
	return rep, err
}

// judged is one request and what its checks found.
type judged struct {
	r       *requestLines
	o       *outcome
	walkers []*walker
}

func verify(in Input) (Report, *trail, error) {
	in.Limits = in.Limits.withDefaults()
	if err := checkInput(in); err != nil {
		return Report{}, nil, err
	}
	anchored, err := checkAnchor(in)
	if err != nil {
		return Report{}, nil, err
	}
	t, err := readTrail(in)
	if err != nil {
		return Report{}, nil, err
	}
	acc, faults, planes := chains(in)
	seals, origin, err := sealsByRequest(acc, in.Limits.Seals)
	if err != nil {
		return Report{}, nil, err
	}
	t.origin = origin
	ids, err := t.requestIDs(seals, in.Limits.Requests)
	if err != nil {
		return Report{}, nil, err
	}
	all := make([]judged, 0, len(ids))
	var walkers []*walker
	for _, id := range ids {
		r := t.requests[id]
		if r == nil {
			r = newRequest(id)
		}
		j := judged{r: r, o: &outcome{covered: map[*line]bool{}}}
		t.checkLines(r, j.o)
		j.walkers = t.checkSeals(r, seals[id], j.o)
		walkers = append(walkers, j.walkers...)
		all = append(all, j)
	}
	t.lowest = t.lowestCovering(walkers)
	rep := Report{Faults: faults, Planes: planes, Events: t.events, Gaps: t.gaps, Duplicates: t.dup, Anchored: in.Anchor != nil}
	if rep.Anchored {
		rep.Anchor = judgeAnchor(in, anchored, acc, bothPruned(in))
	}
	for _, j := range all {
		t.settle(j.o, j.walkers)
		rep.Requests = append(rep.Requests, t.verdict(j.r, j.o))
	}
	return rep, t, nil
}

// requestIDs is every request a present line or an accepted seal names, at
// most limit, sorted.
func (t *trail) requestIDs(seals map[string][]*evidencev1.Seal, limit int) ([]string, error) {
	ids := make([]string, 0, len(t.requests)+len(seals))
	for id := range t.requests {
		ids = append(ids, id)
	}
	for id := range seals {
		if t.requests[id] == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) > limit {
		return nil, fmt.Errorf("%w: %d requests, the bound is %d", ErrBound, len(ids), limit)
	}
	slices.Sort(ids)
	return ids, nil
}

// checkInput refuses a tenant or project the identifier rule refuses, no
// expected plane or more than the planes limit, a plane id that is not an
// identifier or whose key is not an Ed25519 public key with an id, and more
// checkpoints than the checkpoints limit.
func checkInput(in Input) error {
	if contract.CheckID(in.Tenant) != nil || contract.CheckID(in.Project) != nil {
		return fmt.Errorf("%w: the tenant or the project is not an identifier", ErrInput)
	}
	switch {
	case len(in.Planes) == 0:
		return fmt.Errorf("%w: no expected plane", ErrInput)
	case len(in.Planes) > in.Limits.Planes:
		return fmt.Errorf("%w: %d planes, the bound is %d", ErrBound, len(in.Planes), in.Limits.Planes)
	case len(in.Checkpoints) > in.Limits.Checkpoints:
		return fmt.Errorf("%w: %d checkpoints, the bound is %d", ErrBound, len(in.Checkpoints), in.Limits.Checkpoints)
	}
	for id, key := range in.Planes {
		if contract.CheckID(id) != nil || key.ID == "" || len(key.Public) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: a plane id that is not an identifier, or a plane with no key", ErrInput)
		}
	}
	return nil
}

// sealsByRequest is every accepted checkpoint's seals by request id, at
// most limit in all, and the checkpoint each came from.
func sealsByRequest(acc []accepted, limit int) (map[string][]*evidencev1.Seal, map[*evidencev1.Seal]*evidencev1.Checkpoint, error) {
	out := map[string][]*evidencev1.Seal{}
	origin := map[*evidencev1.Seal]*evidencev1.Checkpoint{}
	total := 0
	for _, a := range acc {
		for _, s := range a.cp.GetSeals() {
			if total++; total > limit {
				return nil, nil, fmt.Errorf("%w: more than %d seals", ErrBound, limit)
			}
			out[s.GetRequestId()] = append(out[s.GetRequestId()], s)
			origin[s] = a.cp
		}
	}
	return out, origin, nil
}
