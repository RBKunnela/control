package recovery_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/recovery"
)

// TestARestoreCarriesAVersion2PauseFileAsThePlanes: a backup taken while the
// pause file was version 2, which names no tenant or project, restores into
// a lost pause file as version 5 of the plane's tenant and project with
// every entry it held. A backup whose file names another project is refused,
// and the lost file stays lost.
func TestARestoreCarriesAVersion2PauseFileAsThePlanes(t *testing.T) {
	for _, c := range []struct {
		name, backup string
		want         error
	}{
		{"a version 2 file", `{"schema_version":"2","entries":[{"id":"p1","scope":{"kind":"provider","provider":"orders"},"created_at":"2026-09-24T10:00:00Z","reason":"test"}]}`, nil},
		{"a file of another project", `{"schema_version":"5","tenant":"acme","project":"billing","entries":[{"id":"p1","scope":{"kind":"global"},"created_at":"2026-09-24T10:00:00Z","reason":"test"}]}`, pause.ErrOtherTenancy},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPlane(t, directoryBlock)
			p.raiseFloor(t, 1, d1, t0)
			p.openRun(t, confidential)
			writeFile(t, p.path("pause/pause.json"), []byte(c.backup))
			dir := filepath.Join(t.TempDir(), "backup")
			if _, err := recovery.Backup(t.Context(), p.cfg, dir, t0); err != nil {
				t.Fatalf("Backup: %v", err)
			}
			if err := os.Remove(p.path("pause/pause.json")); err != nil {
				t.Fatal(err)
			}
			_, err := recovery.Restore(t.Context(), p.cfg, dir, restoreAt)
			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Fatalf("Restore = %v, want %v", err, c.want)
				}
				if _, err := os.Lstat(p.path("pause/pause.json")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("a refused restore wrote the pause file: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}
			l, err := pause.List(p.path("pause/pause.json"))
			if err != nil || l.Tenancy != planeTenancy || len(l.Entries) != 1 || l.Entries[0].ID != "p1" {
				t.Errorf("the restored pause file lists %+v, %v; want p1 under acme/orders", l, err)
			}
		})
	}
}
