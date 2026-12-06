package checkpointer

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	evidencev1alpha1 "github.com/guardana/control/api/gen/go/guardana/control/evidence/v1alpha1"
	"github.com/guardana/control/internal/evidence/checkpoint"
)

// TestACheckpointIsDueWhenALineWasSpooledAndTheIntervalPassed: no
// checkpoint before the interval, none with nothing spooled since the last,
// one at the interval exactly.
func TestACheckpointIsDueWhenALineWasSpooledAndTheIntervalPassed(t *testing.T) {
	r := newRig(t, Mark{})
	steps := []struct {
		at    time.Duration
		note  string
		total int
	}{
		{59 * time.Second, "req-1", 0},
		{time.Minute, "", 1},
		{90 * time.Second, "req-2", 1},
		{2*time.Minute - time.Second, "", 1},
		{2 * time.Minute, "", 2},
		{10 * time.Minute, "", 2},
	}
	for _, s := range steps {
		r.clock.set(s.at)
		if s.note != "" {
			r.note(s.note, 1)
		}
		if err := r.signer.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := len(r.log.checkpoints(t)); got != s.total {
			t.Fatalf("at %s: %d checkpoints, want %d", s.at, got, s.total)
		}
	}
	cps := r.log.checkpoints(t)
	wantCheckpoint(t, cps[0], 1, "", "req-1")
	wantCheckpoint(t, cps[1], 2, r.floor.raised[0].Digest, "req-2")
	if !cps[0].GetIssuedAt().AsTime().Equal(t0.Add(time.Minute)) {
		t.Errorf("the first checkpoint was issued at %v", cps[0].GetIssuedAt().AsTime())
	}
}

// wantCheckpoint holds cp to its sequence, the digest before it and the one
// request it seals.
func wantCheckpoint(t *testing.T, cp *evidencev1alpha1.Checkpoint, sequence uint64, prev, request string) {
	t.Helper()
	if cp.GetSequence() != sequence || cp.GetPrevCheckpointDigest() != prev || len(cp.GetSeals()) != 1 ||
		cp.GetSeals()[0].GetRequestId() != request {
		t.Errorf("checkpoint %d = %v", sequence, cp)
	}
}

// TestACleanStopSignsWhatIsHeldOrNothing: a stop signs before the interval,
// with the seals held, and with none when nothing was spooled.
func TestACleanStopSignsWhatIsHeldOrNothing(t *testing.T) {
	r := newRig(t, Mark{})
	if err := r.signer.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.note("req-1", 2)
	r.clock.set(time.Second)
	if err := r.signer.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	cps := r.log.checkpoints(t)
	if len(cps) != 2 || len(cps[0].GetSeals()) != 0 || len(cps[1].GetSeals()) != 1 || cps[1].GetSeals()[0].GetEventCount() != 2 {
		t.Fatalf("checkpoints = %v", cps)
	}
	if len(r.floor.raised) != 2 || r.floor.raised[1].Sequence != 2 {
		t.Errorf("floor raised to %v", r.floor.raised)
	}
}

// TestSealsPastTheBoundTakeAnotherCheckpoint: the bound's count of seals is
// one checkpoint, one more is two, chained and each in order.
func TestSealsPastTheBoundTakeAnotherCheckpoint(t *testing.T) {
	for _, c := range []struct{ seals, checkpoints int }{
		{checkpoint.MaxSealsPerCheckpoint, 1}, {checkpoint.MaxSealsPerCheckpoint + 1, 2}, {2*checkpoint.MaxSealsPerCheckpoint + 1, 3},
	} {
		t.Run(fmt.Sprint(c.seals), func(t *testing.T) {
			r := newRig(t, Mark{})
			for i := range c.seals {
				r.note(fmt.Sprintf("req-%04d", c.seals-i), 3)
			}
			if err := r.signer.Stop(t.Context()); err != nil {
				t.Fatal(err)
			}
			cps := r.log.checkpoints(t)
			if len(cps) != c.checkpoints {
				t.Fatalf("%d checkpoints, want %d", len(cps), c.checkpoints)
			}
			total := 0
			for i, cp := range cps {
				total += len(cp.GetSeals())
				if cp.GetSequence() != uint64(i+1) || (i > 0 && cp.GetPrevCheckpointDigest() != r.floor.raised[i-1].Digest) {
					t.Errorf("checkpoint %d: sequence %d prev %s", i, cp.GetSequence(), cp.GetPrevCheckpointDigest())
				}
			}
			if total != c.seals || cps[0].GetSeals()[0].GetRequestId() != "req-0001" {
				t.Errorf("%d seals, the first of %s", total, cps[0].GetSeals()[0].GetRequestId())
			}
		})
	}
}

// TestASignerGoesOnFromTheHigherOfItsFloorAndItsLog: a log behind its floor
// goes on from the floor, a log ahead from the log and raises the floor, and
// one sequence named with two digests is refused, at the log's highest or at
// a line of the floor's sequence a log ahead of it holds.
func TestASignerGoesOnFromTheHigherOfItsFloorAndItsLog(t *testing.T) {
	d3, d5, other := link("cp", 3), link("cp", 5), link("other", 5)
	other3 := link("other", 3)
	cases := []struct {
		name       string
		floor, log Mark
		held       map[uint64]string
		from       Mark
		raise      bool
		err        error
	}{
		{"nothing kept", Mark{}, Mark{}, nil, Mark{}, false, nil},
		{"a log behind the floor", Mark{5, d5}, Mark{3, d3}, map[uint64]string{3: d3}, Mark{5, d5}, false, nil},
		{"no log, a floor", Mark{5, d5}, Mark{}, nil, Mark{5, d5}, false, nil},
		{"no floor, a log holding a sequence 0", Mark{}, Mark{5, d5}, map[uint64]string{0: d3, 5: d5}, Mark{5, d5}, true, nil},
		{"a log ahead of the floor", Mark{3, d3}, Mark{5, d5}, map[uint64]string{3: d3, 5: d5}, Mark{5, d5}, true, nil},
		{"a log ahead, the floor's line pruned", Mark{3, d3}, Mark{5, d5}, map[uint64]string{5: d5}, Mark{5, d5}, true, nil},
		{"both at one", Mark{5, d5}, Mark{5, d5}, map[uint64]string{5: d5}, Mark{5, d5}, false, nil},
		{"a fork", Mark{5, d5}, Mark{5, other}, map[uint64]string{5: other}, Mark{}, false, ErrForked},
		{"a log ahead, a fork at the floor", Mark{3, d3}, Mark{5, d5}, map[uint64]string{3: other3, 5: d5}, Mark{}, false, ErrForked},
	}
	for _, c := range cases {
		at := func(sequence uint64) (string, bool) {
			d, ok := c.held[sequence]
			return d, ok
		}
		from, raise, err := Resume(c.floor, c.log, at)
		if from != c.from || raise != c.raise || !errors.Is(err, c.err) {
			t.Errorf("%s: Resume = %v %v %v, want %v %v %v", c.name, from, raise, err, c.from, c.raise, c.err)
		}
	}
	r := newRig(t, Mark{5, d5})
	if err := r.signer.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	cp := r.log.checkpoints(t)[0]
	if cp.GetSequence() != 6 || cp.GetPrevCheckpointDigest() != d5 {
		t.Errorf("after the floor at 5: sequence %d prev %s", cp.GetSequence(), cp.GetPrevCheckpointDigest())
	}
}

// TestACheckpointNotKeptRaisesNoFloorAndIsSignedAgain: a refused append
// leaves the floor, marks the integrity unknown and keeps the seals for the
// next checkpoint, which clears it.
func TestACheckpointNotKeptRaisesNoFloorAndIsSignedAgain(t *testing.T) {
	r := newRig(t, Mark{})
	r.note("req-1", 1)
	r.log.fail = errRefused
	if err := r.signer.Stop(t.Context()); !errors.Is(err, errRefused) {
		t.Fatalf("Stop = %v", err)
	}
	if len(r.floor.raised) != 0 || !r.state.Has(CauseAppend) {
		t.Fatalf("floor %v, causes %v", r.floor.raised, r.state.causes)
	}
	r.log.fail = nil
	r.note("req-1", 2)
	if err := r.signer.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	cps := r.log.checkpoints(t)
	if len(cps) != 1 || cps[0].GetSequence() != 1 || len(cps[0].GetSeals()) != 1 || cps[0].GetSeals()[0].GetEventCount() != 2 {
		t.Fatalf("checkpoints = %v", cps)
	}
	if state, causes := r.state.State(); state != StateKnown {
		t.Errorf("state %s %v after a kept checkpoint", state, causes)
	}
}

// TestASignatureOrAFloorThatFailsMarksTheIntegrityUnknown: each failure
// sets its own cause.
func TestASignatureOrAFloorThatFailsMarksTheIntegrityUnknown(t *testing.T) {
	r := newRig(t, Mark{})
	r.signer.cfg.Key = testKey[:10]
	if err := r.signer.Stop(t.Context()); err == nil || !r.state.Has(CauseSign) {
		t.Errorf("a key that cannot sign: %v, causes %v", err, r.state.causes)
	}
	r.signer.cfg.Key = testKey
	r.floor.fail = errRefused
	if err := r.signer.Stop(t.Context()); !errors.Is(err, errRefused) || !r.state.Has(CauseFloor) || r.state.Has(CauseSign) {
		t.Errorf("a floor that cannot be raised: %v, causes %v", err, r.state.causes)
	}
	if len(r.log.checkpoints(t)) != 1 {
		t.Errorf("the checkpoint whose floor failed was not kept")
	}
	r.floor.fail = nil
	if err := r.signer.Stop(t.Context()); err != nil || r.state.Has(CauseFloor) {
		t.Errorf("a floor raised again: %v, causes %v", err, r.state.causes)
	}
	if cps := r.log.checkpoints(t); cps[1].GetSequence() != 2 {
		t.Errorf("the checkpoint after a failed raise is %d", cps[1].GetSequence())
	}
	if st := r.signer.Stats(); st != (Stats{Kept: 2, SignFailures: 1, FloorFailures: 1, Sequence: 2}) {
		t.Errorf("stats = %+v", st)
	}
}

// TestNoteNeverWaitsOnTheSigner: while an append holds the signer, every
// note returns.
func TestNoteNeverWaitsOnTheSigner(t *testing.T) {
	r := newRig(t, Mark{})
	r.log.block, r.log.entered = make(chan struct{}), make(chan struct{})
	r.note("req-1", 1)
	done := make(chan error, 1)
	go func() { done <- r.signer.Stop(t.Context()) }()
	<-r.log.entered
	noted := make(chan struct{})
	go func() {
		for i := range 1000 {
			r.note("req-2", i+1)
		}
		close(noted)
	}()
	select {
	case <-noted:
	case <-time.After(10 * time.Second):
		t.Fatal("a note waited on the signer")
	}
	close(r.log.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !r.notary.pending() {
		t.Error("the notes made during the signature were lost")
	}
}

// TestANotaryKeepsEachChainFurthestAlong: a seal behind the one held is
// passed over, and a line in no chain is not noted.
func TestANotaryKeepsEachChainFurthestAlong(t *testing.T) {
	n := NewNotary()
	n.Note(Seal{RequestID: "r", ChainStart: link("r", 1), Count: 3, Last: link("r", 3)})
	n.Note(Seal{RequestID: "r", ChainStart: link("r", 1), Count: 2, Last: link("r", 2)})
	n.Note(Seal{RequestID: "r", Count: 4, Last: link("r", 4)})
	n.Note(Seal{RequestID: "q", ChainStart: link("q", 1), Last: link("q", 1)})
	got := n.take()
	if len(got) != 1 || got[0].Count != 3 || got[0].Last != link("r", 3) {
		t.Fatalf("held %v", got)
	}
	if n.pending() {
		t.Error("take left a seal")
	}
}

// TestACheckpointTheLogDidNotWriteIsNotKept: an append that writes nothing
// and returns no error is a checkpoint not kept: the integrity is unknown for
// the append, nothing is counted kept, the floor stays, and the next
// checkpoint is signed at the same sequence.
func TestACheckpointTheLogDidNotWriteIsNotKept(t *testing.T) {
	r := newRig(t, Mark{})
	r.note("req-1", 1)
	r.log.drop = true
	if err := r.signer.Stop(t.Context()); err == nil || !strings.Contains(err.Error(), "checkpoint 1") {
		t.Fatalf("Stop = %v; want an error naming checkpoint 1", err)
	}
	wantAppendFailed(t, r)
	r.log.drop = false
	if err := r.signer.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	cps := r.log.checkpoints(t)
	if len(cps) != 1 || cps[0].GetSequence() != 1 || cps[0].GetPrevCheckpointDigest() != "" || len(cps[0].GetSeals()) != 1 {
		t.Fatalf("checkpoints after the log wrote again = %v; want the first, with its seal", cps)
	}
}

// wantAppendFailed holds r to one append failure, nothing kept, the
// integrity unknown for the append alone and no floor raised.
func wantAppendFailed(t *testing.T, r *rig) {
	t.Helper()
	if st := r.signer.Stats(); st != (Stats{AppendFailures: 1}) {
		t.Errorf("stats = %+v; want one append failure and nothing kept", st)
	}
	if state, causes := r.state.State(); state != StateUnknown || len(causes) != 1 || causes[0] != CauseAppend {
		t.Errorf("integrity %s %v; want unknown for the append", state, causes)
	}
	if len(r.floor.raised) != 0 {
		t.Errorf("floor raised to %v", r.floor.raised)
	}
}
