package checkpointer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/checkpointfile"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

var (
	testKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	t0      = time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
)

// clock is a plane clock a test moves.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) set(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = t0.Add(d)
}

// memLog keeps lines in memory; fail refuses an append, drop answers one
// with nothing written and no error, and block, when set, holds one until it
// is closed.
type memLog struct {
	mu    sync.Mutex
	lines [][]byte
	fail  error
	drop  bool
	block chan struct{}
	// entered is closed when an append starts waiting on block.
	entered chan struct{}
}

func (l *memLog) Append(_ context.Context, line []byte) (bool, error) {
	if l.block != nil {
		close(l.entered)
		<-l.block
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return false, l.fail
	}
	if l.drop {
		return false, nil
	}
	l.lines = append(l.lines, append([]byte(nil), line...))
	return true, nil
}

// checkpoints decodes every line kept.
func (l *memLog) checkpoints(t *testing.T) []*evidencev1alpha1.Checkpoint {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*evidencev1alpha1.Checkpoint
	for _, line := range l.lines {
		env, err := checkpointfile.ParseEnvelope(line)
		if err != nil {
			t.Fatal(err)
		}
		cp, err := checkpoint.Decode(env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cp)
	}
	return out
}

func (l *memLog) holds(sequence uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		env, _ := checkpointfile.ParseEnvelope(line)
		if cp, err := checkpoint.Decode(env.Payload); err == nil && cp.GetSequence() == sequence {
			return true
		}
	}
	return false
}

// memFloor records each raise and refuses one of a checkpoint its log does
// not hold yet.
type memFloor struct {
	log    *memLog
	raised []Mark
	fail   error
}

func (f *memFloor) Raise(_ context.Context, sequence uint64, digest string) error {
	if f.fail != nil {
		return f.fail
	}
	if !f.log.holds(sequence) {
		return fmt.Errorf("checkpoint %d raised before the log kept it", sequence)
	}
	f.raised = append(f.raised, Mark{Sequence: sequence, Digest: digest})
	return nil
}

type rig struct {
	clock  *clock
	notary *Notary
	log    *memLog
	floor  *memFloor
	state  *Integrity
	signer *Signer
}

func newRig(t *testing.T, from Mark) *rig {
	t.Helper()
	r := &rig{clock: &clock{at: t0}, notary: NewNotary(), log: &memLog{}, state: NewIntegrity()}
	r.floor = &memFloor{log: r.log}
	r.signer = NewSigner(Config{Plane: "plane-a", Tenant: "acme", Project: "orders", Key: testKey, Interval: time.Minute,
		Now: r.clock.now}, from, r.notary, r.log, r.floor, r.state)
	return r
}

// link is the digest of a made-up line n of request req.
func link(req string, n int) string {
	return checkpoint.Digest(fmt.Appendf(nil, "%s line %d", req, n))
}

// note notes request req's chain at count lines.
func (r *rig) note(req string, count int) {
	r.notary.Note(Seal{RequestID: req, ChainStart: link(req, 1), Count: uint64(count), Last: link(req, count)}) //nolint:gosec // G115: a small test count
}

var errRefused = errors.New("refused")
