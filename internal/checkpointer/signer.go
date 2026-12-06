package checkpointer

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
)

// Log keeps a signed checkpoint's envelope line durably before Append
// returns true and nil; false is a line it did not write.
type Log interface {
	Append(ctx context.Context, line []byte) (bool, error)
}

// Floor is the raise-only record of the last checkpoint kept, which a
// restored log never lowers.
type Floor interface {
	Raise(ctx context.Context, sequence uint64, digest string) error
}

// Mark is a checkpoint by its sequence and the digest the next names; the
// zero Mark is none, which the first checkpoint follows.
type Mark struct {
	Sequence uint64
	Digest   string
}

// ErrForked is a floor and a log that name one sequence with two digests.
var ErrForked = errors.New("checkpointer: the floor and the log name one checkpoint with two digests")

// Resume is the checkpoint the next one follows: the higher of the floor's
// and the log's last, so a log restored behind the floor goes on from the
// floor. raise reports a log ahead of the floor, kept before a raise that
// did not happen. at answers the digest of the line of a sequence the log
// holds; one at the floor's sequence that is not the floor's is ErrForked,
// as is a log whose last is the floor's sequence with another digest.
func Resume(floor, log Mark, at func(sequence uint64) (string, bool)) (from Mark, raise bool, err error) {
	if d, ok := at(floor.Sequence); ok && floor.Sequence > 0 && d != floor.Digest {
		return Mark{}, false, fmt.Errorf("%w: checkpoint %d", ErrForked, floor.Sequence)
	}
	switch {
	case floor.Sequence == log.Sequence && floor.Digest != log.Digest:
		return Mark{}, false, ErrForked
	case log.Sequence > floor.Sequence:
		return log, true, nil
	}
	return floor, false, nil
}

// Config is whose checkpoints a signer signs, with what, and how often.
type Config struct {
	Plane, Tenant, Project string
	Key                    ed25519.PrivateKey
	Interval               time.Duration
	// Now is the plane's clock, which dates each checkpoint and the interval.
	Now func() time.Time
	// Trusted says again, before each checkpoint, that the key signs for no
	// other authority the plane trusts; nil asks nothing.
	Trusted func(context.Context) error
}

// Signer signs the seals a notary holds into checkpoints, keeps each in the
// log and then raises the floor.
type Signer struct {
	cfg    Config
	notary *Notary
	log    Log
	floor  Floor
	state  *Integrity

	mu   sync.Mutex
	last Mark
	// at is when the last checkpoint was issued, or the signer started.
	at time.Time

	kept, signFailures, appendFailures, floorFailures, sequence atomic.Uint64
}

// NewSigner returns a signer going on from the checkpoint from.
func NewSigner(cfg Config, from Mark, notary *Notary, log Log, floor Floor, state *Integrity) *Signer {
	s := &Signer{cfg: cfg, notary: notary, log: log, floor: floor, state: state, last: from, at: cfg.Now()}
	s.sequence.Store(from.Sequence)
	return s
}

// Stats counts what a signer did: the checkpoints kept, the signatures,
// appends and floor raises that failed, and the sequence of the last kept.
type Stats struct {
	Kept, SignFailures, AppendFailures, FloorFailures uint64
	Sequence                                          uint64
}

// Stats reports the counters as they stand, without waiting on a checkpoint
// under way.
func (s *Signer) Stats() Stats {
	return Stats{Kept: s.kept.Load(), SignFailures: s.signFailures.Load(), AppendFailures: s.appendFailures.Load(),
		FloorFailures: s.floorFailures.Load(), Sequence: s.sequence.Load()}
}

// Tick signs a checkpoint when one is due: a line was spooled to a chain
// since the last, and the interval passed since it.
func (s *Signer) Tick(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.notary.pending() || s.cfg.Now().Sub(s.at) < s.cfg.Interval {
		return nil
	}
	return s.issue(ctx)
}

// Stop signs the checkpoint of a clean stop, whatever the interval says,
// holding no seal when no line was spooled since the last.
func (s *Signer) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issue(ctx)
}

// issue signs every seal held, in as many checkpoints as the seal bound
// takes. A checkpoint that cannot be signed or kept holds its seals and the
// ones after for the next try; a floor that cannot be raised past a kept one
// stops nothing, since the next start goes on from the log.
func (s *Signer) issue(ctx context.Context) error {
	now := s.cfg.Now()
	s.at = now
	if err := s.trusted(ctx); err != nil {
		return err
	}
	runs := chunks(s.notary.take())
	var raised error
	for i, seals := range runs {
		if err := s.keep(ctx, now, seals); err != nil {
			for _, rest := range runs[i:] {
				s.notary.putBack(rest)
			}
			return errors.Join(raised, err)
		}
		if err := s.floor.Raise(ctx, s.last.Sequence, s.last.Digest); err != nil {
			s.state.Set(CauseFloor)
			s.floorFailures.Add(1)
			raised = errors.Join(raised, fmt.Errorf("raising the checkpoint floor to %d: %w", s.last.Sequence, err))
			continue
		}
		s.state.Clear(CauseFloor)
	}
	return raised
}

// trusted asks Trusted, marking the integrity unknown for CauseTrust while
// it refuses; the seals stay with the notary for the next checkpoint.
func (s *Signer) trusted(ctx context.Context) error {
	if s.cfg.Trusted == nil {
		return nil
	}
	if err := s.cfg.Trusted(ctx); err != nil {
		s.state.Set(CauseTrust)
		return fmt.Errorf("the checkpoint key: %w", err)
	}
	s.state.Clear(CauseTrust)
	return nil
}

// keep signs one checkpoint over seals after s.last and appends it.
func (s *Signer) keep(ctx context.Context, now time.Time, seals []Seal) error {
	cp := &evidencev1alpha1.Checkpoint{PlaneId: s.cfg.Plane, TenantId: s.cfg.Tenant, ProjectId: s.cfg.Project,
		Sequence: s.last.Sequence + 1, PrevCheckpointDigest: s.last.Digest, IssuedAt: timestamppb.New(now)}
	for _, seal := range seals {
		cp.Seals = append(cp.Seals, &evidencev1alpha1.Seal{RequestId: seal.RequestID, ChainStartDigest: seal.ChainStart,
			EventCount: seal.Count, LastLineDigest: seal.Last})
	}
	line, digest, err := checkpointfile.Sign(cp, s.cfg.Key)
	if err != nil {
		s.state.Set(CauseSign)
		s.signFailures.Add(1)
		return fmt.Errorf("signing checkpoint %d: %w", cp.GetSequence(), err)
	}
	wrote, err := s.log.Append(ctx, line)
	if err == nil && !wrote {
		err = errors.New("the log wrote nothing")
	}
	if err != nil {
		s.state.Set(CauseAppend)
		s.appendFailures.Add(1)
		return fmt.Errorf("keeping checkpoint %d: %w", cp.GetSequence(), err)
	}
	s.state.Clear(CauseSign)
	s.state.Clear(CauseAppend)
	s.last = Mark{Sequence: cp.GetSequence(), Digest: digest}
	s.kept.Add(1)
	s.sequence.Store(s.last.Sequence)
	return nil
}

// Run ticks the signer at every value of tick until ctx ends, reporting
// each failure to failed.
func (s *Signer) Run(ctx context.Context, tick <-chan time.Time, failed func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if err := s.Tick(ctx); err != nil {
				failed(err)
			}
		}
	}
}
