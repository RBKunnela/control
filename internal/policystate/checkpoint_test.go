package policystate_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/policystate"
)

const (
	checkpointMarkerP1 = `{"schema_version":"1.0","kind":"checkpoint","plane":"p1","tenant":"t1","project":"A"}` + "\n"
	checkpointEmptyP1  = `{"schema_version":"1.0","plane":"p1","tenant":"t1","project":"A","serial":null,"digest":null}` + "\n"
	checkpointAt5P1    = `{"schema_version":"1.0","plane":"p1","tenant":"t1","project":"A","serial":5,"digest":"` + d5 + `"}` + "\n"
)

var scopeP1 = policystate.CheckpointScope{Plane: "p1", Tenant: "t1", Project: "A"}

func checkpointDir(t testing.TB, scope policystate.CheckpointScope) string {
	t.Helper()
	dir := newDir(t)
	if err := policystate.InitCheckpoint(t.Context(), dir, scope); err != nil {
		t.Fatalf("InitCheckpoint(%s): %v", dir, err)
	}
	return dir
}

// TestInitCheckpointMakesAFloorWithNoSequenceAndNeverAgain: the floor starts
// with no sequence, in the bytes pinned here, and a second init, or one over
// a removed floor file, is refused rather than lowering it.
func TestInitCheckpointMakesAFloorWithNoSequenceAndNeverAgain(t *testing.T) {
	dir := checkpointDir(t, scopeP1)
	if got := readFile(t, filepath.Join(dir, "checkpoint.meta")); got != checkpointMarkerP1 {
		t.Errorf("the marker = %q, want %q", got, checkpointMarkerP1)
	}
	if got := readFile(t, filepath.Join(dir, "checkpoint.floor.json")); got != checkpointEmptyP1 {
		t.Errorf("the floor file = %q, want %q", got, checkpointEmptyP1)
	}
	if f, err := policystate.ReadCheckpoint(dir, scopeP1); err != nil || f.HasSerial() {
		t.Errorf("ReadCheckpoint = %+v, %v; want no sequence", f, err)
	}
	if err := policystate.InitCheckpoint(t.Context(), dir, scopeP1); !errors.Is(err, policystate.ErrExists) {
		t.Errorf("InitCheckpoint again = %v, want ErrExists", err)
	}
	if err := os.Remove(filepath.Join(dir, "checkpoint.floor.json")); err != nil {
		t.Fatal(err)
	}
	if err := policystate.InitCheckpoint(t.Context(), dir, scopeP1); !errors.Is(err, policystate.ErrFloorRemoved) {
		t.Errorf("InitCheckpoint over a removed floor = %v, want ErrFloorRemoved", err)
	}
	if _, err := policystate.ReadCheckpoint(dir, scopeP1); !errors.Is(err, policystate.ErrNoFloor) {
		t.Errorf("ReadCheckpoint of a removed floor = %v, want ErrNoFloor", err)
	}
}

// TestRaiseCheckpointOnlyRaises: a higher sequence is taken, the floor's own
// with its digest is taken as it is, and a lower one or the floor's with
// another digest is refused, leaving the file as it was.
func TestRaiseCheckpointOnlyRaises(t *testing.T) {
	dir := checkpointDir(t, scopeP1)
	if f, err := policystate.RaiseCheckpoint(t.Context(), dir, scopeP1, 5, d5); err != nil || f.Serial != 5 {
		t.Fatalf("RaiseCheckpoint to 5 = %+v, %v", f, err)
	}
	if got := readFile(t, filepath.Join(dir, "checkpoint.floor.json")); got != checkpointAt5P1 {
		t.Errorf("the floor file = %q, want %q", got, checkpointAt5P1)
	}
	if _, err := policystate.RaiseCheckpoint(t.Context(), dir, scopeP1, 5, d5); err != nil {
		t.Errorf("RaiseCheckpoint at the floor = %v", err)
	}
	if _, err := policystate.RaiseCheckpoint(t.Context(), dir, scopeP1, 4, d6); !errors.Is(err, policystate.ErrCheckpointBelowFloor) {
		t.Errorf("RaiseCheckpoint to 4 = %v, want ErrCheckpointBelowFloor", err)
	}
	if _, err := policystate.RaiseCheckpoint(t.Context(), dir, scopeP1, 5, d6); !errors.Is(err, policystate.ErrCheckpointForked) {
		t.Errorf("RaiseCheckpoint to 5 of another digest = %v, want ErrCheckpointForked", err)
	}
	if got := readFile(t, filepath.Join(dir, "checkpoint.floor.json")); got != checkpointAt5P1 {
		t.Errorf("a refused raise changed the floor file to %q", got)
	}
	if f, err := policystate.RaiseCheckpoint(t.Context(), dir, scopeP1, 6, d6); err != nil || f.Serial != 6 {
		t.Errorf("RaiseCheckpoint to 6 = %+v, %v", f, err)
	}
}

// TestACheckpointFloorIsItsScopesAlone: another plane, tenant or project
// reads and raises nothing in it, and a pause floor directory is not one.
func TestACheckpointFloorIsItsScopesAlone(t *testing.T) {
	dir := checkpointDir(t, scopeP1)
	for _, other := range []policystate.CheckpointScope{
		{Plane: "p2", Tenant: "t1", Project: "A"}, {Plane: "p1", Tenant: "t2", Project: "A"}, {Plane: "p1", Tenant: "t1", Project: "B"},
	} {
		if _, err := policystate.ReadCheckpoint(dir, other); !errors.Is(err, policystate.ErrCheckpointScope) {
			t.Errorf("ReadCheckpoint(%+v) = %v, want ErrCheckpointScope", other, err)
		}
		if _, err := policystate.RaiseCheckpoint(t.Context(), dir, other, 1, d5); !errors.Is(err, policystate.ErrCheckpointScope) {
			t.Errorf("RaiseCheckpoint(%+v) = %v, want ErrCheckpointScope", other, err)
		}
	}
	if _, err := policystate.ReadCheckpoint(pauseDir(t), scopeP1); !errors.Is(err, policystate.ErrWrongKind) {
		t.Errorf("ReadCheckpoint of a pause floor = %v, want ErrWrongKind", err)
	}
	if _, err := policystate.ReadCheckpoint(dir, policystate.CheckpointScope{Plane: "", Tenant: "t1", Project: "A"}); !errors.Is(err, policystate.ErrCheckpointInvalid) {
		t.Errorf("an empty plane = %v, want ErrCheckpointInvalid", err)
	}
}

// checkpointFloorAt is a checkpoint floor of scope at serial with digest.
func checkpointFloorAt(t *testing.T, serial int64, digest string, scope policystate.CheckpointScope) string {
	t.Helper()
	dir := checkpointDir(t, scope)
	if _, err := policystate.RaiseCheckpoint(t.Context(), dir, scope, serial, digest); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestRestoreCheckpointNeverLowers: a backup above the live floor raises it,
// one below leaves it, and one at its sequence with another digest is a fork.
func TestRestoreCheckpointNeverLowers(t *testing.T) {
	at := checkpointFloorAt
	live := at(t, 3, d3, scopeP1)
	if err := policystate.CheckCheckpoint(t.Context(), live, at(t, 5, d5, scopeP1), scopeP1); err != nil {
		t.Fatalf("CheckCheckpoint of a higher backup = %v", err)
	}
	if _, err := policystate.RestoreCheckpoint(t.Context(), live, at(t, 5, d5, scopeP1), scopeP1, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := policystate.ReadCheckpoint(live, scopeP1); err != nil || got.Serial != 5 || got.Digest != d5 {
		t.Fatalf("floor = %+v, %v; want 5", got, err)
	}
	if _, err := policystate.RestoreCheckpoint(t.Context(), live, at(t, 4, d6, scopeP1), scopeP1, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := policystate.ReadCheckpoint(live, scopeP1); got.Serial != 5 {
		t.Fatalf("a lower backup lowered the floor to %d", got.Serial)
	}
	if _, err := policystate.RestoreCheckpoint(t.Context(), live, at(t, 5, d6, scopeP1), scopeP1, nil); !errors.Is(err, policystate.ErrCheckpointForked) {
		t.Errorf("a backup at the floor's sequence with another digest = %v, want ErrCheckpointForked", err)
	}
}

// TestRestoreCheckpointRefusesAnotherPlane: another plane's backup is
// refused and moves nothing; a missing live directory is built from the
// backup.
func TestRestoreCheckpointRefusesAnotherPlane(t *testing.T) {
	at := checkpointFloorAt
	live := at(t, 5, d5, scopeP1)
	other := policystate.CheckpointScope{Plane: "p2", Tenant: "t1", Project: "A"}
	if _, err := policystate.RestoreCheckpoint(t.Context(), live, at(t, 9, d7, other), scopeP1, nil); !errors.Is(err, policystate.ErrCheckpointScope) {
		t.Errorf("another plane's backup = %v, want ErrCheckpointScope", err)
	}
	if got, _ := policystate.ReadCheckpoint(live, scopeP1); got.Serial != 5 {
		t.Fatalf("a refused restore moved the floor to %d", got.Serial)
	}
	missing := filepath.Join(t.TempDir(), "built")
	if _, err := policystate.RestoreCheckpoint(t.Context(), missing, at(t, 2, d3, scopeP1), scopeP1, nil); err != nil {
		t.Fatalf("restoring into a missing directory: %v", err)
	}
	if got, err := policystate.ReadCheckpoint(missing, scopeP1); err != nil || got.Serial != 2 {
		t.Errorf("the built floor = %+v, %v; want 2", got, err)
	}
}
