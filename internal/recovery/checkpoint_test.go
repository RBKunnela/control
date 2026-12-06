package recovery_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/policystate"
	"github.com/guardana/control/internal/recovery"
)

var checkpointScope = policystate.CheckpointScope{Plane: "plane-a", Tenant: "acme", Project: "orders"}

// checkpointPlane is a directory plane that signs checkpoints.
func checkpointPlane(t *testing.T) *plane {
	t.Helper()
	p := newPlane(t, directoryBlock)
	cfg := strings.Replace(string(readOrFail(t, p.path("plane.yaml"))), "evidence:\n  dir: spool\n",
		"plane_id: plane-a\nevidence:\n  dir: spool\n  checkpoint_key: checkpoint.key\n  checkpoint_floor_dir: checkpointfloor\n", 1)
	writeFile(t, p.path("plane.yaml"), []byte(cfg))
	p.load(t)
	return p
}

// putCheckpointFloor makes the plane's checkpoint floor serial's, or
// removes it at 0.
func (p *plane) putCheckpointFloor(t *testing.T, serial int64) {
	t.Helper()
	dir := p.path("checkpointfloor")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if serial == 0 {
		return
	}
	if err := policystate.InitCheckpoint(t.Context(), dir, checkpointScope); err != nil {
		t.Fatal(err)
	}
	if _, err := policystate.RaiseCheckpoint(t.Context(), dir, checkpointScope, serial, digestOf(serial)); err != nil {
		t.Fatal(err)
	}
}

// TestRestoreNeverLowersTheCheckpointFloor: the checkpoint floor is backed
// up and comes back at the higher of the backup's serial and the live one,
// built from the backup where the live floor is gone.
func TestRestoreNeverLowersTheCheckpointFloor(t *testing.T) {
	for _, c := range []struct{ backup, live int64 }{{5, 3}, {3, 5}, {4, 0}, {4, 4}} {
		t.Run(fmt.Sprintf("backup %d live %d", c.backup, c.live), func(t *testing.T) {
			p := checkpointPlane(t)
			p.putCheckpointFloor(t, c.backup)
			dir := filepath.Join(t.TempDir(), "backup")
			if _, err := recovery.Backup(t.Context(), p.cfg, dir, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, recovery.ClassCheckpointFloor)); err != nil {
				t.Fatalf("the backup holds no checkpoint floor: %v", err)
			}
			p.putCheckpointFloor(t, c.live)
			if _, err := recovery.Restore(t.Context(), p.cfg, dir, restoreAt); err != nil {
				t.Fatal(err)
			}
			got, err := policystate.ReadCheckpoint(p.path("checkpointfloor"), checkpointScope)
			if err != nil {
				t.Fatal(err)
			}
			if want := max(c.backup, c.live); got.Serial != want || got.Digest != digestOf(want) {
				t.Errorf("floor = %d %s, want %d", got.Serial, got.Digest, want)
			}
		})
	}
}

// TestACheckpointFloorOfAnotherPlaneIsNotRestored: a backup's floor of
// another plane id is refused before anything is written.
func TestACheckpointFloorOfAnotherPlaneIsNotRestored(t *testing.T) {
	p := checkpointPlane(t)
	p.putCheckpointFloor(t, 2)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := recovery.Backup(t.Context(), p.cfg, dir, t0); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(readOrFail(t, p.path("plane.yaml"))), "plane_id: plane-a", "plane_id: plane-b", 1)
	writeFile(t, p.path("plane.yaml"), []byte(cfg))
	p.load(t)
	if _, err := recovery.Restore(t.Context(), p.cfg, dir, restoreAt); err == nil {
		t.Fatal("a floor of plane-a was restored into plane-b")
	}
	got, err := policystate.ReadCheckpoint(p.path("checkpointfloor"), checkpointScope)
	if err != nil || got.Serial != 2 {
		t.Errorf("live floor = %+v, %v; want plane-a's at 2 untouched", got, err)
	}
}
