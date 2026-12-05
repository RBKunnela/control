package checkpoint

import (
	"math"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
)

// lastPresent is whether the line a seal names as its last is present.
func (t *trail) lastPresent(s *evidencev1alpha1.Seal) bool {
	return t.byDigest[s.GetLastLineDigest()] != nil
}

// lowestCovering is c_min per plane: the lowest sequence among its accepted
// checkpoints holding a seal that covers a present line, its count at or
// above that line's position in the chain. A plane with none is absent from
// it. A present chain start counts without a rule of its own: a seal whose
// last line is present is placed at its count, and one whose last line is
// absent walks forward from the start, placing it at 1.
func (t *trail) lowestCovering(walkers []*walker) map[string]uint64 {
	out := map[string]uint64{}
	for _, w := range walkers {
		low := w.lowestKnown()
		if low == 0 {
			continue
		}
		for _, s := range w.list {
			if s.GetEventCount() < low {
				continue
			}
			cp := t.origin[s]
			plane, seq := cp.GetPlaneId(), cp.GetSequence()
			if cmin, ok := out[plane]; !ok || seq < cmin {
				out[plane] = seq
			}
		}
	}
	return out
}

// settle classes what the walks of one request found missing, once every
// plane's c_min is known. A head no chain's missing prefix ends at follows
// events missing from the middle of its chain, from a chain whose start is
// present, or from a chain no seal places it in.
func (t *trail) settle(o *outcome, walkers []*walker) {
	prefixed := map[*line]bool{}
	for _, w := range walkers {
		if h := w.settle(); h != nil {
			prefixed[h] = true
		}
	}
	for _, h := range o.heads {
		if !prefixed[h] {
			o.missing = true
		}
	}
}

// settle classes the events missing from one chain and returns the line its
// missing prefix ends at, if any: the chain's lowest line placed, when its
// start is absent. A seal past that line naming an absent one finds events
// missing.
func (w *walker) settle() *line {
	if w.absent {
		w.settleAbsent()
		return nil
	}
	low := w.lowestKnown()
	if low == 0 || w.first != nil {
		return nil
	}
	for _, count := range w.pending {
		w.o.missing = w.o.missing || count > low
	}
	head := w.known[low]
	w.classify(w.t.pruned && head.first && w.prunable(low))
	return head
}

// settleAbsent classes a chain no line of which is present: pruned only when
// a prune can explain all of it and no present line of the request could be
// one of its.
func (w *walker) settleAbsent() {
	w.classify(w.t.pruned && w.prunable(math.MaxUint64) && !w.t.orphaned(w.r))
}

func (w *walker) classify(pruned bool) {
	if pruned {
		w.o.pruned = true
	} else {
		w.o.missing = true
	}
}

// prunable is whether a prune can explain the chain's events below position
// low: every seal counting fewer events is in a checkpoint below its plane's
// c_min, and on every plane sealing position low-1 the lowest checkpoint doing
// so is at or below that plane's c_min. A checkpoint above c_min that first
// seals low-1 dates the missing events after a present line, so no prune took
// them. A plane with no c_min shows nothing of where the prune ended.
func (w *walker) prunable(low uint64) bool {
	first := map[string]uint64{}
	for _, s := range w.list {
		cp := w.t.origin[s]
		plane, seq := cp.GetPlaneId(), cp.GetSequence()
		cmin, ok := w.t.lowest[plane]
		if !ok || (s.GetEventCount() < low && seq >= cmin) {
			return false
		}
		if s.GetEventCount() < low-1 {
			continue
		}
		if f, seen := first[plane]; !seen || seq < f {
			first[plane] = seq
		}
	}
	for plane, seq := range first {
		if seq > w.t.lowest[plane] {
			return false
		}
	}
	return true
}

// orphaned is whether a present line of r does not lead back, link by link
// through present lines of r, to a present ACTION_PROPOSED with an empty
// link: such a line could be one of a chain whose start is absent. It is
// judged once per request.
func (t *trail) orphaned(r *requestLines) bool {
	if r.rooted == 0 {
		r.rooted = 1
		if t.findOrphan(r) {
			r.rooted = 2
		}
	}
	return r.rooted == 2
}

func (t *trail) findOrphan(r *requestLines) bool {
	rooted := map[*line]bool{}
	for _, y := range r.lines {
		var path []*line
		cur, ok := y, false
		for {
			t.steps++
			if v, seen := rooted[cur]; seen {
				ok = v
				break
			}
			path = append(path, cur)
			if cur.link == "" {
				ok = cur.proposed
				break
			}
			prev := t.byDigest[cur.link]
			if prev == nil || prev.request != r.id || len(path) > len(r.lines) {
				break
			}
			cur = prev
		}
		for _, p := range path {
			rooted[p] = ok
		}
		if !ok {
			return true
		}
	}
	return false
}
