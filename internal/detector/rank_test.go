package detector_test

import (
	"testing"

	controlv1 "github.com/guardana/control/api/gen/go/guardana/control/v1"
	"github.com/guardana/control/internal/detector"
)

// TestTheCapRanksDeterministicOverHeuristicOverModel: a claim is within a
// cap exactly when it is no stronger, DETERMINISTIC being the strongest and
// MODEL the weakest, and a zero or unknown number on either side reads as
// MODEL. The expected cell is written out for every pair, never derived.
func TestTheCapRanksDeterministicOverHeuristicOverModel(t *testing.T) {
	const (
		u = controlv1.FindingSource_FINDING_SOURCE_UNSPECIFIED
		d = controlv1.FindingSource_FINDING_SOURCE_DETERMINISTIC
		h = controlv1.FindingSource_FINDING_SOURCE_HEURISTIC
		m = controlv1.FindingSource_FINDING_SOURCE_MODEL
	)
	four, minusOne := controlv1.FindingSource(4), controlv1.FindingSource(-1)
	order := []controlv1.FindingSource{u, d, h, m, four, minusOne}
	// within[claim][cap], in the order above.
	within := [6][6]bool{
		u: {true, true, true, true, true, true},
		d: {false, true, false, false, false, false},
		h: {false, true, true, false, false, false},
		m: {true, true, true, true, true, true},
		4: {true, true, true, true, true, true},
		5: {true, true, true, true, true, true},
	}
	for i, claim := range order {
		for j, highest := range order {
			if got := detector.WithinCap(claim, highest); got != within[i][j] {
				t.Errorf("WithinCap(claim %d, cap %d) = %v, want %v", claim, highest, got, within[i][j])
			}
		}
	}
}
