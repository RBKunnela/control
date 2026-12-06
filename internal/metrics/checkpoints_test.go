package metrics

import (
	"testing"

	"github.com/guardana/control/internal/checkpointer"
)

// TestAKnownCheckpointIntegrityReadsZeroUnderEveryCause: while a key is
// configured every cause has a sample, 0 but under a cause set, so an alert
// on a cause reading 1 has a series to fire on; checkpoint_signing reads
// whether the signer signs, not whether a key is configured.
func TestAKnownCheckpointIntegrityReadsZeroUnderEveryCause(t *testing.T) {
	known := map[checkpointer.Cause]uint64{}
	for _, c := range checkpointer.Causes() {
		known[c] = 0
	}
	stalled := map[checkpointer.Cause]uint64{}
	for c := range known {
		stalled[c] = 0
	}
	stalled[checkpointer.CauseStalled] = 1
	for name, c := range map[string]struct {
		reading CheckpointReading
		signing string
		set     checkpointer.Cause
	}{
		"known":   {CheckpointReading{Signing: true, Unknown: known}, "1", ""},
		"stalled": {CheckpointReading{Unknown: stalled}, "0", checkpointer.CauseStalled},
	} {
		families := parse(t, Reading{Checkpoints: c.reading})
		if s, ok := family(t, families, Prefix()+"checkpoint_signing").One(map[string]string{}); !ok || s.Raw != c.signing {
			t.Errorf("%s: checkpoint_signing = %+v, want %s", name, s, c.signing)
		}
		f := family(t, families, Prefix()+"checkpoint_integrity_unknown")
		if len(f.Samples) != len(checkpointer.Causes()) {
			t.Errorf("%s: %d samples, want one per cause: %+v", name, len(f.Samples), f.Samples)
		}
		for _, cause := range checkpointer.Causes() {
			want := "0"
			if cause == c.set {
				want = "1"
			}
			if s, ok := f.One(map[string]string{"cause": string(cause)}); !ok || s.Raw != want {
				t.Errorf("%s: cause %s reads %+v, want %s", name, cause, s, want)
			}
		}
	}
}
