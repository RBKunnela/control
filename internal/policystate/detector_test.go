package policystate_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/policystate"
)

const (
	detectorMarkerAcme = `{"schema_version":"1.0","kind":"detector","detector":"acme-scan","tenant":"t1","project":"A"}` + "\n"
	detectorEmptyAcme  = `{"schema_version":"1.0","detector":"acme-scan","tenant":"t1","project":"A","serial":null,"digest":null,"sequence":0,"reset_reason":null,"reset_from":null}` + "\n"
	detectorAt5Acme    = `{"schema_version":"1.0","detector":"acme-scan","tenant":"t1","project":"A","serial":5,"digest":"` + d5 + `","sequence":7,"reset_reason":null,"reset_from":null}` + "\n"
)

var scopeAcme = policystate.DetectorScope{Detector: "acme-scan", Tenant: "t1", Project: "A"}

func detectorDir(t testing.TB) string {
	t.Helper()
	dir := newDir(t)
	if err := policystate.InitDetector(t.Context(), dir, scopeAcme); err != nil {
		t.Fatalf("InitDetector(%s): %v", dir, err)
	}
	return dir
}

func detectorAt(serial int64, digest string, sequence int64) policystate.DetectorFloor {
	return policystate.DetectorFloor{DetectorScope: scopeAcme, Serial: serial, Digest: digest, Sequence: sequence}
}

// TestInitDetectorMakesAFloorWithNothingAndNeverAgain: the floor starts with
// no serial and sequence 0, in the bytes pinned here, and a second init, or
// one over a removed floor file, is refused rather than lowering it.
func TestInitDetectorMakesAFloorWithNothingAndNeverAgain(t *testing.T) {
	dir := detectorDir(t)
	if got := readFile(t, filepath.Join(dir, "detector.meta")); got != detectorMarkerAcme {
		t.Errorf("the marker = %q, want %q", got, detectorMarkerAcme)
	}
	if got := readFile(t, filepath.Join(dir, "detector.floor.json")); got != detectorEmptyAcme {
		t.Errorf("the floor file = %q, want %q", got, detectorEmptyAcme)
	}
	if f, err := policystate.ReadDetector(t.Context(), dir, scopeAcme); err != nil || f != (policystate.DetectorFloor{DetectorScope: scopeAcme}) {
		t.Errorf("ReadDetector = %+v, %v; want nothing held", f, err)
	}
	if err := policystate.InitDetector(t.Context(), dir, scopeAcme); !errors.Is(err, policystate.ErrExists) {
		t.Errorf("InitDetector again = %v, want ErrExists", err)
	}
	if err := os.Remove(filepath.Join(dir, "detector.floor.json")); err != nil {
		t.Fatal(err)
	}
	if err := policystate.InitDetector(t.Context(), dir, scopeAcme); !errors.Is(err, policystate.ErrFloorRemoved) {
		t.Errorf("InitDetector over a removed floor = %v, want ErrFloorRemoved", err)
	}
	if _, err := policystate.ReadDetector(t.Context(), dir, scopeAcme); !errors.Is(err, policystate.ErrNoFloor) {
		t.Errorf("ReadDetector of a removed floor = %v, want ErrNoFloor", err)
	}
}

// TestRaiseDetectorOnlyRaises: a higher sequence is taken, at the floor's
// serial or a higher one, and the floor itself, a lower serial, a lower
// sequence or the floor's serial with another digest is refused, leaving the
// file as it was.
func TestRaiseDetectorOnlyRaises(t *testing.T) {
	dir := detectorDir(t)
	if f, err := policystate.RaiseDetector(t.Context(), dir, detectorAt(5, d5, 7)); err != nil || f != detectorAt(5, d5, 7) {
		t.Fatalf("RaiseDetector to 5/7 = %+v, %v", f, err)
	}
	if got := readFile(t, filepath.Join(dir, "detector.floor.json")); got != detectorAt5Acme {
		t.Errorf("the floor file = %q, want %q", got, detectorAt5Acme)
	}
	refusedRaises(t, dir)
	for _, next := range []policystate.DetectorFloor{detectorAt(5, d5, 8), detectorAt(6, d6, 9)} {
		if f, err := policystate.RaiseDetector(t.Context(), dir, next); err != nil || f != next {
			t.Errorf("RaiseDetector to %+v = %+v, %v", next, f, err)
		}
	}
	if f, err := policystate.ReadDetector(t.Context(), dir, scopeAcme); err != nil || f != detectorAt(6, d6, 9) {
		t.Errorf("ReadDetector = %+v, %v", f, err)
	}
}

// refusedRaises fails unless each raise below, beside or outside the floor
// at 5/7 in dir is refused and leaves the floor file as it was.
func refusedRaises(t *testing.T, dir string) {
	t.Helper()
	for name, c := range map[string]struct {
		next policystate.DetectorFloor
		want error
	}{
		"a lower serial":             {detectorAt(4, d6, 8), policystate.ErrDetectorBelowFloor},
		"a lower sequence":           {detectorAt(5, d5, 6), policystate.ErrDetectorBelowFloor},
		"the floor itself":           {detectorAt(5, d5, 7), policystate.ErrDetectorBelowFloor},
		"the sequence, a new serial": {detectorAt(6, d6, 7), policystate.ErrDetectorBelowFloor},
		"the serial, another digest": {detectorAt(5, d6, 8), policystate.ErrDetectorForked},
		"no sequence":                {detectorAt(6, d6, 0), policystate.ErrDetectorInvalid},
		"no serial":                  {detectorAt(0, "", 8), policystate.ErrDetectorInvalid},
		"another scope":              {policystate.DetectorFloor{DetectorScope: policystate.DetectorScope{Detector: "beta", Tenant: "t1", Project: "A"}, Serial: 6, Digest: d6, Sequence: 8}, policystate.ErrDetectorScope},
	} {
		if _, err := policystate.RaiseDetector(t.Context(), dir, c.next); !errors.Is(err, c.want) {
			t.Errorf("%s: RaiseDetector = %v, want %v", name, err, c.want)
		}
		if got := readFile(t, filepath.Join(dir, "detector.floor.json")); got != detectorAt5Acme {
			t.Fatalf("%s: a refused raise changed the floor file to %q", name, got)
		}
	}
}

// TestADetectorFloorIsOfOneScopeAndKind: a read for another scope, a
// detector floor read as a checkpoint floor and a checkpoint directory read
// as a detector floor are refused.
func TestADetectorFloorIsOfOneScopeAndKind(t *testing.T) {
	dir := detectorDir(t)
	if _, err := policystate.ReadDetector(t.Context(), dir, policystate.DetectorScope{Detector: "acme-scan", Tenant: "t1", Project: "B"}); !errors.Is(err, policystate.ErrDetectorScope) {
		t.Errorf("ReadDetector of another project = %v, want ErrDetectorScope", err)
	}
	if _, err := policystate.ReadCheckpoint(dir, scopeP1); err == nil {
		t.Error("a detector floor read as a checkpoint floor")
	}
	if _, err := policystate.ReadDetector(t.Context(), checkpointDir(t, scopeP1), scopeAcme); !errors.Is(err, policystate.ErrWrongKind) {
		t.Errorf("a checkpoint floor read as a detector floor = %v, want ErrWrongKind", err)
	}
	if err := policystate.InitDetector(t.Context(), newDir(t), policystate.DetectorScope{Detector: "", Tenant: "t1", Project: "A"}); !errors.Is(err, policystate.ErrDetectorInvalid) {
		t.Errorf("InitDetector of no detector = %v, want ErrDetectorInvalid", err)
	}
}
