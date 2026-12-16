package checkpoint

import (
	"crypto/ed25519"
	"errors"
	"time"
)

// The totals one verification holds by default. Past any of them Verify
// refuses the input with ErrBound and judges nothing.
const (
	MaxExports     = 10_000
	MaxEvents      = 1_000_000
	MaxRequests    = 100_000
	MaxCheckpoints = 100_000
	MaxSeals       = 1_000_000
	// MaxPlanes bounds the expected planes, and so the keys: one per plane.
	MaxPlanes = 64
)

// Limits are the totals one verification holds; a zero field is its
// default above.
type Limits struct {
	Exports, Events, Requests, Checkpoints, Seals, Planes int
}

// DefaultLimits is every total at its default.
func DefaultLimits() Limits {
	return Limits{Exports: MaxExports, Events: MaxEvents, Requests: MaxRequests, Checkpoints: MaxCheckpoints,
		Seals: MaxSeals, Planes: MaxPlanes}
}

// withDefaults is l with each zero field at its default.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	or := func(v, def int) int {
		if v == 0 {
			return def
		}
		return v
	}
	return Limits{Exports: or(l.Exports, d.Exports), Events: or(l.Events, d.Events), Requests: or(l.Requests, d.Requests),
		Checkpoints: or(l.Checkpoints, d.Checkpoints), Seals: or(l.Seals, d.Seals), Planes: or(l.Planes, d.Planes)}
}

var (
	// ErrInput is input Verify cannot judge: exports that do not chain, a
	// query whose tenant or project filter leaves out the verified one, an
	// event line the codec refuses, an event outside the query, the tenant
	// or the project, no plane, a plane with no key.
	ErrInput = errors.New("checkpoint: input not verifiable")
	// ErrBound is input past one of the input's Limits.
	ErrBound = errors.New("checkpoint: input past a bound")
)

// Verdict is what Verify says of one request. The zero value is unknown and
// is never a pass.
type Verdict uint8

// The verdicts, in no order of precedence; Verify's precedence is altered,
// truncated, unsealed, filtered, pruned, verified.
const (
	Unknown Verdict = iota
	// Verified: every event a seal counts is present and linked, and every
	// present event is sealed.
	Verified
	// Altered: a link or a seal that does not match the lines.
	Altered
	// Truncated: an event a link or a seal names is missing, and neither a
	// prune nor the query explains it.
	Truncated
	// Unsealed: a present event no checkpoint seals.
	Unsealed
	// Pruned: missing events the export's prune marker explains.
	Pruned
	// Filtered: missing events the export's query explains.
	Filtered
)

var verdictNames = [...]string{"unknown", "verified", "altered", "truncated", "unsealed", "pruned", "filtered"}

func (v Verdict) String() string {
	if int(v) < len(verdictNames) {
		return verdictNames[v]
	}
	return verdictNames[Unknown]
}

// FaultKind is what is wrong with a plane's chain of checkpoints.
type FaultKind uint8

// The chain faults.
const (
	_ FaultKind = iota
	// Malformed: a payload type other than PayloadType, or a payload Decode
	// refuses.
	Malformed
	// UnexpectedPlane: a checkpoint of a plane not expected.
	UnexpectedPlane
	// BadSignature: a signature the plane's key does not verify.
	BadSignature
	// OtherScope: a checkpoint of another tenant or project.
	OtherScope
	// Gap: sequences missing between two present.
	Gap
	// NoStart: a chain whose first sequence is not 1, its head not pruned
	// by both exports' word.
	NoStart
	// Replay: a checkpoint repeating an earlier one.
	Replay
	// Fork: two different checkpoints with one sequence.
	Fork
	// OutOfOrder: a sequence below one read before it.
	OutOfOrder
	// PrevMismatch: a previous digest that is not the digest of the
	// checkpoint before it.
	PrevMismatch
	// NoCheckpoint: an expected plane with no valid checkpoint.
	NoCheckpoint
)

var faultNames = [...]string{"", "malformed", "unexpected_plane", "bad_signature", "other_scope", "gap", "no_start",
	"replay", "fork", "out_of_order", "prev_mismatch", "no_checkpoint"}

func (k FaultKind) String() string {
	if int(k) < len(faultNames) && k != 0 {
		return faultNames[k]
	}
	return "unknown"
}

// Key is a plane's public key and the id its envelopes name it by.
type Key struct {
	ID     string
	Public ed25519.PublicKey
}

// Envelope is one DSSE envelope with its one signature.
type Envelope struct {
	PayloadType string
	Payload     []byte
	KeyID       string
	Sig         []byte
}

// Filters are an evidence export's query filters, as its header repeats them.
type Filters struct {
	Requests, Runs, Tenants, Projects, Kinds []string
}

// Export is one evidence export: what its header and trailer say, and each
// event record's event member as its bytes stand in the record.
type Export struct {
	After, Source    string
	PrunedBefore     uint64
	Filters          Filters
	Events           [][]byte
	Gaps, Duplicates int
	NextCursor       string
	EndReached       bool
}

// Input is everything one verification reads.
type Input struct {
	Tenant, Project string
	// Planes is the key of every expected plane, by plane id.
	Planes map[string]Key
	// Exports are the evidence exports in the order they chain.
	Exports []Export
	// Checkpoints are the checkpoint export's envelopes in its order, and
	// HeadPruned whether its header says checkpoints before them are gone.
	// HeadPruned counts only when the first export follows pruned segments.
	Checkpoints []Envelope
	HeadPruned  bool
	// Anchor is the checkpoint anchor the export is held to; nil is none.
	Anchor *Anchor
	Limits Limits
}

// Request is one request's verdict: the present events a seal covers, and
// the present events none does.
type Request struct {
	ID           string
	Verdict      Verdict
	Sealed, Tail int
}

// Fault is one chain fault: the plane, empty when the checkpoint names none
// that could be read, the checkpoint's place in the export from 1, and the
// sequences it concerns.
type Fault struct {
	Plane    string
	Kind     FaultKind
	Index    int
	From, To uint64
}

// Plane is what the valid checkpoints of one expected plane say: the lowest
// and the newest sequence, when the newest was issued, and how many there
// are.
type Plane struct {
	ID             string
	Lowest, Newest uint64
	IssuedAt       time.Time
	Checkpoints    int
	Faults         int
}

// Report is a verification's outcome.
type Report struct {
	Requests         []Request
	Faults           []Fault
	Planes           []Plane
	Events           int
	Gaps, Duplicates int
	// Anchored says an anchor was given, and Anchor is its verdict on each
	// expected plane, in id order.
	Anchored bool
	Anchor   []AnchorResult
}
