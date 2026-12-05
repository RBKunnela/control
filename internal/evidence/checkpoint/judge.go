package checkpoint

import (
	"cmp"
	"slices"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
)

// outcome is what the checks found of one request.
type outcome struct {
	altered bool
	// missing is an event a link or a seal names that is not present and
	// no prune explains; pruned, one a prune explains.
	missing, pruned bool
	covered         map[*line]bool
	// heads are the present lines whose link names a line not present.
	heads []*line
}

// checkLines judges the present lines alone: an event id two lines carry,
// two lines whose links name one line, a link that does not name the line
// its predecessor id names, an empty link after a filled one, and a link
// into another request. A link naming a line not present makes its line a
// head, classed once the seals are walked.
func (t *trail) checkLines(r *requestLines, o *outcome) {
	o.altered = r.twice || r.forked()
	for _, y := range r.lines {
		if x := r.byEventID[y.prevID]; y.prevID != "" && x != nil {
			if (y.link != "" && y.link != x.digest) || (y.link == "" && x.link != "") {
				o.altered = true
			}
			continue
		}
		if y.link == "" {
			continue
		}
		if prev := t.byDigest[y.link]; prev != nil {
			o.altered = o.altered || prev.request != y.request
			continue
		}
		o.heads = append(o.heads, y)
	}
}

// forked is whether two lines of r link to one line.
func (r *requestLines) forked() bool {
	for _, next := range r.children {
		if len(next) > 1 {
			return true
		}
	}
	return false
}

// checkSeals walks every seal naming the request, one chain at a time and
// within a chain from the longest seal down, and returns each chain's walker
// for settle.
func (t *trail) checkSeals(r *requestLines, seals []*evidencev1alpha1.Seal, o *outcome) []*walker {
	byChain := map[string][]*evidencev1alpha1.Seal{}
	for _, s := range seals {
		byChain[s.GetChainStartDigest()] = append(byChain[s.GetChainStartDigest()], s)
	}
	starts := make([]string, 0, len(byChain))
	for start := range byChain {
		starts = append(starts, start)
	}
	slices.Sort(starts)
	out := make([]*walker, 0, len(starts))
	for _, start := range starts {
		list := byChain[start]
		slices.SortFunc(list, func(a, b *evidencev1alpha1.Seal) int {
			return cmp.Or(cmp.Compare(b.GetEventCount(), a.GetEventCount()), cmp.Compare(a.GetLastLineDigest(), b.GetLastLineDigest()))
		})
		w := &walker{t: t, r: r, o: o, start: start, first: t.byDigest[start], list: list, known: map[uint64]*line{}}
		out = append(out, w)
		if w.first == nil && !slices.ContainsFunc(list, t.lastPresent) {
			w.absent = true
			continue
		}
		for _, s := range list {
			w.seal(s)
		}
	}
	return out
}

// walker places one chain's present lines at their positions, 1 being the
// chain's ACTION_PROPOSED, as its seals count them.
type walker struct {
	t     *trail
	r     *requestLines
	o     *outcome
	start string
	// first is the chain's start line when present.
	first *line
	list  []*evidencev1alpha1.Seal
	known map[uint64]*line
	// absent is a chain neither whose start nor any seal's last line is
	// present.
	absent bool
	// pending are the counts of seals whose last line and chain start are
	// both absent.
	pending []uint64
	// reach is the last position the forward walk placed, 0 before it ran.
	reach uint64
}

// seal judges one seal: the line at its count must be the line it names.
func (w *walker) seal(s *evidencev1alpha1.Seal) {
	count := s.GetEventCount()
	last := w.t.byDigest[s.GetLastLineDigest()]
	if at, ok := w.known[count]; ok {
		w.o.altered = w.o.altered || at != last
		return
	}
	switch {
	case last != nil:
		w.back(last, count)
	case w.first == nil:
		w.pending = append(w.pending, count)
	case w.reach > 0:
		// The forward walk placed every count it reached, so this one lies
		// past where it stopped.
		w.o.missing = true
	default:
		w.forward(count)
	}
}

// back walks the links from the sealed line at position pos to the chain's
// start, which must be an ACTION_PROPOSED with an empty link, the seal's
// chain start, at position 1. A position placed before ends the walk, and so
// does a link naming a line not present: that line is a head checkLines
// found.
func (w *walker) back(cur *line, pos uint64) {
	for steps := 0; ; steps++ {
		w.t.steps++
		if prior, ok := w.known[pos]; ok {
			w.o.altered = w.o.altered || prior != cur
			return
		}
		if cur.request != w.r.id || steps > len(w.r.lines) {
			w.o.altered = true
			return
		}
		w.known[pos], w.o.covered[cur] = cur, true
		if cur.link == "" {
			w.o.altered = w.o.altered || pos != 1 || !cur.proposed || cur.digest != w.start
			return
		}
		if pos == 1 {
			w.o.altered = true
			return
		}
		prev := w.t.byDigest[cur.link]
		if prev == nil {
			return
		}
		cur, pos = prev, pos-1
	}
}

// forward walks from the chain's start along the one line linking to each
// toward a seal at count whose last line is not present: reaching count
// finds another line there, and stopping short finds events missing. It
// runs once per chain.
func (w *walker) forward(count uint64) {
	cur := w.first
	if cur.request != w.r.id || !cur.proposed || cur.link != "" {
		w.o.altered = true
		return
	}
	for pos := uint64(1); ; pos++ {
		w.t.steps++
		if prior, ok := w.known[pos]; (ok && prior != cur) || pos > uint64(len(w.r.lines)) {
			w.o.altered = true
			return
		}
		w.known[pos], w.o.covered[cur], w.reach = cur, true, pos
		if pos == count {
			w.o.altered = true
			return
		}
		next := w.r.children[cur.digest]
		switch {
		case len(next) == 1:
			cur = next[0]
		case len(next) > 1 || w.r.succeeded[cur.eventID]:
			w.o.altered = true
			return
		default:
			w.o.missing = true
			return
		}
	}
}

// lowestKnown is the lowest position a walk placed, 0 when none.
func (w *walker) lowestKnown() uint64 {
	var low uint64
	for pos := range w.known {
		if low == 0 || pos < low {
			low = pos
		}
	}
	return low
}

// verdict is the request's one verdict, by precedence: altered, truncated,
// unsealed, filtered, pruned, verified. The query explains every missing
// event of a request it leaves out whole, and of every request under a run
// or kind filter; a present line no seal covers still reads unsealed.
func (t *trail) verdict(r *requestLines, o *outcome) Request {
	req := Request{ID: r.id, Sealed: len(o.covered), Tail: len(r.lines) - len(o.covered)}
	explained := t.partial || t.excludes(r.id)
	switch {
	case o.altered:
		req.Verdict = Altered
	case o.missing && !explained:
		req.Verdict = Truncated
	case req.Tail > 0:
		req.Verdict = Unsealed
	case explained && (o.missing || o.pruned):
		req.Verdict = Filtered
	case o.pruned:
		req.Verdict = Pruned
	default:
		req.Verdict = Verified
	}
	return req
}
