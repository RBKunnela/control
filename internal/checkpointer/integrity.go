package checkpointer

import (
	"slices"
	"sync"
)

// Cause is why the integrity of the plane's checkpoints is unknown.
type Cause string

// The causes, as health and metrics name them.
const (
	// CauseKey is a checkpoint key that could not be read: nothing is signed.
	CauseKey Cause = "key_unreadable"
	// CauseFloor is a checkpoint floor that could not be read at start, so
	// nothing is signed, or one a kept checkpoint could not raise.
	CauseFloor Cause = "floor_unreadable"
	// CauseSign is a checkpoint that could not be signed.
	CauseSign Cause = "sign_failed"
	// CauseAppend is a signed checkpoint the log did not keep.
	CauseAppend Cause = "append_failed"
	// CauseCollector is a checkpoint the collector refused and the exporter
	// quarantined, until it accepts a later one.
	CauseCollector Cause = "collector_refused"
	// CauseTrust is a checkpoint key that another authority the plane trusts
	// now names, or one whose standing could not be asked: nothing is signed
	// until it can be asked again and names none.
	CauseTrust Cause = "key_trust_failed"
	// CauseStalled is an export that could not read the checkpoint log, or
	// whose collector took nothing, several times running, until it sends
	// again or has nothing left to send.
	CauseStalled Cause = "export_stalled"
)

// Causes is every cause, in the order metrics write them.
func Causes() []Cause {
	return []Cause{CauseKey, CauseFloor, CauseSign, CauseAppend, CauseCollector, CauseTrust, CauseStalled}
}

// The states Integrity reports.
const (
	StateOff     = "off"
	StateKnown   = "known"
	StateUnknown = "unknown"
)

// Integrity is whether every checkpoint the plane owes was signed, kept and
// accepted, and when not, each cause. Its zero value is off: no key is
// configured.
type Integrity struct {
	mu     sync.Mutex
	on     bool
	causes map[Cause]bool
}

// NewIntegrity returns the integrity of a plane that signs checkpoints,
// known until a cause is set.
func NewIntegrity() *Integrity { return &Integrity{on: true, causes: map[Cause]bool{}} }

// Set marks the integrity unknown for c.
func (i *Integrity) Set(c Cause) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.on {
		i.causes[c] = true
	}
}

// Clear drops c.
func (i *Integrity) Clear(c Cause) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.causes, c)
}

// State is off, known or unknown, and the causes of an unknown one in order.
func (i *Integrity) State() (string, []Cause) {
	if i == nil {
		return StateOff, nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	switch {
	case !i.on:
		return StateOff, nil
	case len(i.causes) == 0:
		return StateKnown, nil
	}
	out := make([]Cause, 0, len(i.causes))
	for c := range i.causes {
		out = append(out, c)
	}
	slices.Sort(out)
	return StateUnknown, out
}

// Has reports whether c is set.
func (i *Integrity) Has(c Cause) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.causes[c]
}
