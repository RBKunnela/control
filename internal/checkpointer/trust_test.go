package checkpointer

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestAKeyNoLongerTrustedSignsNothing: a re-check that fails before a due
// checkpoint or a stop signs nothing, keeps the seals for later and marks the
// integrity unknown for its own cause; once it passes again the held seals
// are signed and the cause clears.
func TestAKeyNoLongerTrustedSignsNothing(t *testing.T) {
	r := newRig(t, Mark{})
	refusal := errors.New("the trust roster names the key")
	var refuse bool
	asked := 0
	r.signer.cfg.Trusted = func(context.Context) error {
		asked++
		if refuse {
			return refusal
		}
		return nil
	}
	r.note("req-1", 1)
	r.clock.set(time.Minute)
	refuse = true
	if err := r.signer.Tick(t.Context()); !errors.Is(err, refusal) {
		t.Fatalf("Tick = %v, want the refusal", err)
	}
	if err := r.signer.Stop(t.Context()); !errors.Is(err, refusal) {
		t.Fatalf("Stop = %v, want the refusal", err)
	}
	if n := len(r.log.checkpoints(t)); n != 0 || len(r.floor.raised) != 0 {
		t.Fatalf("%d checkpoints and floor %v while the key is refused", n, r.floor.raised)
	}
	wantUnknownForTrust(t, r.state)
	refuse = false
	r.clock.set(2 * time.Minute)
	if err := r.signer.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	cps := r.log.checkpoints(t)
	if len(cps) != 1 {
		t.Fatalf("%d checkpoints once the key is trusted again, want 1", len(cps))
	}
	wantCheckpoint(t, cps[0], 1, "", "req-1")
	if state, _ := r.state.State(); state != StateKnown || asked != 3 {
		t.Errorf("integrity %s after %d checks, want known after 3", state, asked)
	}
}

// wantUnknownForTrust holds state to unknown for CauseTrust alone.
func wantUnknownForTrust(t *testing.T, state *Integrity) {
	t.Helper()
	if got, causes := state.State(); got != StateUnknown || len(causes) != 1 || causes[0] != CauseTrust {
		t.Errorf("integrity %s %v, want unknown for %s", got, causes, CauseTrust)
	}
}
