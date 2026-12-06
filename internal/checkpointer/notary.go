// Package checkpointer notes where each request's hash-linked chain stands
// as the plane spools its lines, and signs checkpoints over those seals on
// an interval and at a clean stop (ADR-0096). Nothing here runs on the
// decision path but Note, which takes one short lock and never waits on a
// signature or a write.
package checkpointer

import (
	"cmp"
	"slices"
	"sync"

	"github.com/guardana/control/internal/evidence/checkpoint"
)

// Seal is where one chain stood at its last line spooled: the request, the
// digest of the chain's first line, how many lines it holds and the digest
// of the last.
type Seal struct {
	RequestID, ChainStart string
	Count                 uint64
	Last                  string
}

type chainKey struct{ request, start string }

// Notary keeps the seal of every chain a line was spooled to since the last
// checkpoint took them.
type Notary struct {
	mu    sync.Mutex
	seals map[chainKey]Seal
}

// NewNotary returns a notary holding no seal.
func NewNotary() *Notary { return &Notary{seals: map[chainKey]Seal{}} }

// Note keeps s as its chain's seal unless the notary holds one further
// along. A line in no chain, which names no start or no count, is passed
// over.
func (n *Notary) Note(s Seal) {
	if s.ChainStart == "" || s.Count == 0 || s.RequestID == "" || s.Last == "" {
		return
	}
	k := chainKey{s.RequestID, s.ChainStart}
	n.mu.Lock()
	defer n.mu.Unlock()
	if held, ok := n.seals[k]; !ok || held.Count < s.Count {
		n.seals[k] = s
	}
}

// pending reports whether the notary holds a seal.
func (n *Notary) pending() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.seals) > 0
}

// take returns every seal held, in the order a checkpoint lists them, and
// holds none after.
func (n *Notary) take() []Seal {
	n.mu.Lock()
	held := n.seals
	n.seals = map[chainKey]Seal{}
	n.mu.Unlock()
	out := make([]Seal, 0, len(held))
	for _, s := range held {
		out = append(out, s)
	}
	sortSeals(out)
	return out
}

// putBack holds seals a checkpoint could not be kept with again, each unless
// a seal further along was noted since.
func (n *Notary) putBack(seals []Seal) {
	for _, s := range seals {
		n.Note(s)
	}
}

// sortSeals orders seals by request id, then by chain start, as
// checkpoint.Check requires.
func sortSeals(seals []Seal) {
	slices.SortFunc(seals, func(a, b Seal) int {
		return cmp.Or(cmp.Compare(a.RequestID, b.RequestID), cmp.Compare(a.ChainStart, b.ChainStart))
	})
}

// chunks splits sorted seals into runs of at most
// checkpoint.MaxSealsPerCheckpoint, one per checkpoint; no seal is one empty
// run, as a clean stop signs.
func chunks(seals []Seal) [][]Seal {
	if len(seals) == 0 {
		return [][]Seal{nil}
	}
	var out [][]Seal
	for start := 0; start < len(seals); start += checkpoint.MaxSealsPerCheckpoint {
		out = append(out, seals[start:min(start+checkpoint.MaxSealsPerCheckpoint, len(seals))])
	}
	return out
}
